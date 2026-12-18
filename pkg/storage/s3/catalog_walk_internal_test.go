package s3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go/aws/awserr"
	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/imagestore"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// fakeCatalogFlatStoreDriver models the distribution s3-aws driver's flat
// ListObjectsV2 walk: object keys are sorted in strict UTF-8 lexicographical
// order, ancestor directories are synthesized before their descendants,
// ErrSkipDir skips the current directory subtree, and any other non-nil
// callback error halts the walk immediately.
type fakeCatalogFlatStoreDriver struct {
	mocks.StorageDriverMock

	rootDir         string
	keys            []string // relative object paths (no leading slash)
	walkErr         error
	walkErrAfterKey string // if set, return walkErr after visiting this key
	wrapEOFInDriver bool   // if true, wrap callback io.EOF in storagedriver.Error
	statErr         map[string]error
	listCalls       atomic.Int64
	statCalls       atomic.Int64
	visited         []string
	emptyStore      bool
	onVisitFile     func(key string)
}

func (d *fakeCatalogFlatStoreDriver) Name() string { return storageConstants.S3StorageDriverName }

func (d *fakeCatalogFlatStoreDriver) List(_ context.Context, dir string) ([]string, error) {
	d.listCalls.Add(1)

	if d.emptyStore {
		return nil, storagedriver.PathNotFoundError{Path: dir}
	}

	prefix := strings.TrimPrefix(strings.TrimPrefix(dir, d.rootDir), "/")
	if prefix != "" {
		prefix += "/"
	}

	seen := map[string]struct{}{}
	out := make([]string, 0)

	for _, key := range d.keys {
		if !strings.HasPrefix(key, prefix) {
			continue
		}

		rest := strings.TrimPrefix(key, prefix)
		seg := rest
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			seg = rest[:idx]
		}

		full := path.Join(dir, seg)
		if _, ok := seen[full]; !ok {
			seen[full] = struct{}{}
			out = append(out, full)
		}
	}

	if len(out) == 0 {
		return nil, storagedriver.PathNotFoundError{Path: dir}
	}

	sort.Strings(out)

	return out, nil
}

func (d *fakeCatalogFlatStoreDriver) Stat(_ context.Context, target string) (storagedriver.FileInfo, error) {
	d.statCalls.Add(1)

	if err, ok := d.statErr[target]; ok {
		return nil, err
	}

	if d.emptyStore {
		return nil, storagedriver.PathNotFoundError{Path: target}
	}

	rel := strings.TrimPrefix(strings.TrimPrefix(target, d.rootDir), "/")
	if rel == "" {
		if len(d.keys) == 0 {
			return nil, storagedriver.PathNotFoundError{Path: target}
		}

		return storagedriver.FileInfoInternal{FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: true}}, nil
	}

	for _, key := range d.keys {
		if key == rel {
			return storagedriver.FileInfoInternal{
				FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: false},
			}, nil
		}

		if strings.HasPrefix(key, rel+"/") {
			return storagedriver.FileInfoInternal{
				FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: true},
			}, nil
		}
	}

	return nil, storagedriver.PathNotFoundError{Path: target}
}

func (d *fakeCatalogFlatStoreDriver) Walk(_ context.Context, dir string, walkFn storagedriver.WalkFn,
	_ ...func(*storagedriver.WalkOptions),
) error {
	if d.walkErr != nil && d.walkErrAfterKey == "" {
		return d.walkErr
	}

	if d.emptyStore || len(d.keys) == 0 {
		return storagedriver.PathNotFoundError{Path: dir}
	}

	sorted := slices.Clone(d.keys)
	sort.Strings(sorted)

	rootPrefix := strings.TrimRight(dir, "/")
	prevDir := ""
	skipPrefix := ""

	for _, key := range sorted {
		if skipPrefix != "" && (key == skipPrefix || strings.HasPrefix(key, skipPrefix+"/")) {
			continue
		}

		skipPrefix = ""

		// Synthesize newly entered ancestor directories, matching s3-aws directoryDiff.
		keyDir := path.Dir(key)
		if keyDir != "." && keyDir != prevDir {
			prevParts := catalogSplitPath(prevDir)
			currParts := catalogSplitPath(keyDir)

			common := 0
			for common < len(prevParts) && common < len(currParts) && prevParts[common] == currParts[common] {
				common++
			}

			for i := common; i < len(currParts); i++ {
				dirRel := strings.Join(currParts[:i+1], "/")
				fullDir := path.Join(dir, dirRel)
				d.visited = append(d.visited, dirRel)

				fi := storagedriver.FileInfoInternal{FileInfoFields: storagedriver.FileInfoFields{
					Path:    fullDir,
					IsDir:   true,
					ModTime: time.Unix(0, 0),
				}}

				err := walkFn(fi)
				if errors.Is(err, storagedriver.ErrSkipDir) {
					skipPrefix = dirRel
					prevDir = strings.Join(currParts[:i], "/")

					break
				}

				if err != nil {
					if d.wrapEOFInDriver && errors.Is(err, io.EOF) {
						return storagedriver.Error{DriverName: d.Name(), Detail: err}
					}

					return err
				}
			}

			if skipPrefix != "" {
				continue
			}

			prevDir = keyDir
		} else if keyDir == "." {
			prevDir = ""
		}

		if strings.HasSuffix(key, "/") {
			continue
		}

		// Preserve raw object key segments (including repeated slashes or dot components)
		// to match the S3 driver's Walk file callback.
		fullFile := rootPrefix + "/" + key
		d.visited = append(d.visited, key)

		if d.onVisitFile != nil {
			d.onVisitFile(key)
		}

		fi := storagedriver.FileInfoInternal{FileInfoFields: storagedriver.FileInfoFields{
			Path:    fullFile,
			IsDir:   false,
			ModTime: time.Unix(0, 0),
		}}

		if err := walkFn(fi); err != nil {
			if errors.Is(err, storagedriver.ErrSkipDir) {
				skipPrefix = path.Dir(key)

				continue
			}

			if d.wrapEOFInDriver && errors.Is(err, io.EOF) {
				return storagedriver.Error{DriverName: d.Name(), Detail: err}
			}

			return err
		}

		if d.walkErr != nil && d.walkErrAfterKey == key {
			return d.walkErr
		}
	}

	return nil
}

// nonRepoWalkerCatalogDriver wraps an *s3.Driver as a plain storageTypes.Driver
// so imagestore exercises the reference ValidateRepo walk path against the
// exact same object set.
type nonRepoWalkerCatalogDriver struct {
	storageTypes.Driver
}

func catalogSplitPath(target string) []string {
	if target == "" || target == "." {
		return nil
	}

	return strings.Split(target, "/")
}

func addCatalogRepoKeys(keys *[]string, repo string, withBlob bool) {
	*keys = append(*keys,
		path.Join(repo, ispec.ImageIndexFile),
		path.Join(repo, ispec.ImageLayoutFile),
	)

	if withBlob {
		*keys = append(*keys, path.Join(repo, ispec.ImageBlobsDir, "sha256",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	}
}

func newFakeCatalogS3ImageStore(t *testing.T, drv *fakeCatalogFlatStoreDriver) storageTypes.ImageStore {
	t.Helper()

	return NewImageStore(drv.rootDir, t.TempDir(), false, false, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, drv, nil, nil, nil)
}

func newRefCatalogValidateImageStore(t *testing.T, drv *fakeCatalogFlatStoreDriver) storageTypes.ImageStore {
	t.Helper()

	return imagestore.NewImageStore(drv.rootDir, t.TempDir(), false, false, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, &nonRepoWalkerCatalogDriver{Driver: New(drv)}, nil, nil, nil)
}

func acceptAllCatalogRepos(string) (bool, error) { return true, nil }

func TestS3CatalogWalkParityAndZeroPerDirLists(t *testing.T) {
	Convey("S3 single-walk GetNextRepositories matches ValidateRepo order with zero per-directory List calls", t, func() {
		keys := []string{
			// Stray files and invalid names.
			"rootfile",
			"stray/x",
			"half/index.json",
			"half/blobs/sha256/0123",
			"layoutonly/oci-layout",
			"Upper/repo/index.json",
			"Upper/repo/oci-layout",
			"Bad_Name/index.json",
			"Bad_Name/oci-layout",
			// Upload and sync staging directories must be ignored even with layout markers.
			".sync/x/index.json",
			".sync/x/oci-layout",
			"a/.uploads/u1",
			"a/.uploads/nested/index.json",
			"a/.uploads/nested/oci-layout",
			// Layout markers nested inside a valid repo's blobs/ directory must be excluded.
			"a/blobs/nested/index.json",
			"a/blobs/nested/oci-layout",
		}

		for _, repo := range []string{
			"a",
			"a-b",
			"a/b",
			"a/b/c",
			"a/blobs2",
			"a/z",
			"a0",
			"mirror/library/alpine",
			"org/blobs",
			"team/app",
		} {
			addCatalogRepoKeys(&keys, repo, true)
		}

		// A repository with no blobs/ directory at all (valid on remote stores).
		addCatalogRepoKeys(&keys, "empty-blobs/repo", false)

		refDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
		refStore := newRefCatalogValidateImageStore(t, refDrv)

		want, wantMore, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(wantMore, ShouldBeFalse)
		So(refDrv.listCalls.Load(), ShouldBeGreaterThan, 0)

		s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
		s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

		got, gotMore, err := s3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(gotMore, ShouldBeFalse)
		So(got, ShouldResemble, want)
		So(s3Drv.listCalls.Load(), ShouldEqual, 0)

		// Verify exact expected parent-before-child ordering and key inclusions/exclusions.
		So(got, ShouldResemble, []string{
			"a-b",
			"a",
			"a/b",
			"a/b/c",
			"a/blobs2",
			"a/z",
			"a0",
			"empty-blobs/repo",
			"mirror/library/alpine",
			"org/blobs",
			"team/app",
		})

		// Unbounded calls derive cursor membership from the stream without List probes.
		s3Drv.listCalls.Store(0)

		tailWant, tailWantMore, err := refStore.GetNextRepositories("a/b", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)

		tailGot, tailGotMore, err := s3Store.GetNextRepositories("a/b", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(tailGotMore, ShouldEqual, tailWantMore)
		So(tailGot, ShouldResemble, tailWant)
		So(s3Drv.listCalls.Load(), ShouldEqual, 0)

		// Bounded pagination retains ValidateRepo and matches every (page, more, err) of refStore.
		for _, pageSize := range []int{1, 2, 3, len(want), len(want) + 1} {
			var paged []string

			last := ""

			for range len(want) + 2 {
				wantPage, wantMore, wantErr := refStore.GetNextRepositories(last, pageSize, acceptAllCatalogRepos)
				gotPage, gotMore, gotErr := s3Store.GetNextRepositories(last, pageSize, acceptAllCatalogRepos)

				So(gotErr, ShouldEqual, wantErr)
				So(gotMore, ShouldEqual, wantMore)
				So(gotPage, ShouldResemble, wantPage)

				paged = append(paged, gotPage...)

				if !gotMore {
					break
				}

				So(len(gotPage), ShouldEqual, pageSize)
				last = gotPage[len(gotPage)-1]
			}

			So(paged, ShouldResemble, want)
		}

		// Directory markers named index.json or oci-layout are not valid OCI files.
		dirMarkerKeys := []string{
			"dirmarker/index.json/sub",
			"dirmarker/oci-layout/sub",
		}
		dirMarkerKeys = append(dirMarkerKeys, keys...)

		dmRefDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: dirMarkerKeys}
		dmRefStore := newRefCatalogValidateImageStore(t, dmRefDrv)
		dmRefGot, _, err := dmRefStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(dmRefGot, ShouldContain, "dirmarker")

		dmS3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: dirMarkerKeys}
		dmS3Store := newFakeCatalogS3ImageStore(t, dmS3Drv)
		dmS3Got, _, err := dmS3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(dmS3Got, ShouldNotContain, "dirmarker")
		So(dmS3Got, ShouldResemble, want)
		So(dmS3Drv.listCalls.Load(), ShouldEqual, 0)
	})
}

func TestS3CatalogWalkPaginationEarlyStopAndFiltering(t *testing.T) {
	Convey("S3 single-walk GetNextRepositories handles early stop, missing last, maxEntries==0, and filterFn", t, func() {
		keys := []string{}
		for _, repo := range []string{"a", "a/b", "b", "c", "d"} {
			addCatalogRepoKeys(&keys, repo, true)
		}

		// Add a non-repo namespace directory so we can test non-repo lastRepo.
		keys = append(keys, "org/stray")

		Convey("Driver.WalkRepos stops via io.EOF (including wrapped driver.Error) and handles finish() errors", func() {
			s3Drv := &fakeCatalogFlatStoreDriver{
				rootDir:         "/zot",
				keys:            keys,
				wrapEOFInDriver: true,
			}

			var seen []string

			err := New(s3Drv).WalkRepos("/zot", func(repo string) error {
				if len(seen) == 1 {
					return io.EOF
				}

				seen = append(seen, repo)

				return nil
			})
			So(errors.Is(err, io.EOF), ShouldBeTrue)
			So(seen, ShouldResemble, []string{"a"})
			So(s3Drv.listCalls.Load(), ShouldEqual, 0)

			for _, visited := range s3Drv.visited {
				So(strings.HasPrefix(visited, "b/"), ShouldBeFalse)
				So(strings.HasPrefix(visited, "c/"), ShouldBeFalse)
				So(strings.HasPrefix(visited, "d/"), ShouldBeFalse)
			}

			// Neither org/a nor org/b sorts past "oci-layout", so both stay pending until finish().
			pendingKeys := []string{}
			addCatalogRepoKeys(&pendingKeys, "org/a", false)
			addCatalogRepoKeys(&pendingKeys, "org/b", false)

			finishDrv := &fakeCatalogFlatStoreDriver{
				rootDir: "/zot",
				keys:    pendingKeys,
			}

			var flushed []string

			err = New(finishDrv).WalkRepos("/zot", func(repo string) error {
				if len(flushed) == 1 {
					return io.EOF
				}

				flushed = append(flushed, repo)

				return nil
			})
			So(errors.Is(err, io.EOF), ShouldBeTrue)
			So(flushed, ShouldResemble, []string{"org/a"})
			So(finishDrv.listCalls.Load(), ShouldEqual, 0)

			finishStore := newFakeCatalogS3ImageStore(t, finishDrv)
			filterErr := errors.New("filter failed during finish")
			page, more, err := finishStore.GetNextRepositories("", -1, func(repo string) (bool, error) {
				if repo == "org/b" {
					return false, filterErr
				}

				return true, nil
			})
			So(errors.Is(err, filterErr), ShouldBeTrue)
			So(more, ShouldBeFalse)
			So(page, ShouldBeEmpty)
		})

		Convey("bounded maxEntries == 0 matches ValidateRepo early stop behavior", func() {
			refDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			refStore := newRefCatalogValidateImageStore(t, refDrv)
			s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

			wantPage, wantMore, wantErr := refStore.GetNextRepositories("", 0, acceptAllCatalogRepos)
			gotPage, gotMore, gotErr := s3Store.GetNextRepositories("", 0, acceptAllCatalogRepos)
			So(gotErr, ShouldEqual, wantErr)
			So(gotMore, ShouldEqual, wantMore)
			So(gotMore, ShouldBeTrue)
			So(gotPage, ShouldResemble, wantPage)
			So(gotPage, ShouldBeEmpty)

			for _, visited := range s3Drv.visited {
				So(strings.HasPrefix(visited, "b/"), ShouldBeFalse)
			}

			// Past the last repository, maxEntries == 0 reports more == false.
			gotPage, gotMore, gotErr = s3Store.GetNextRepositories("d", 0, acceptAllCatalogRepos)
			So(gotErr, ShouldBeNil)
			So(gotMore, ShouldBeFalse)
			So(gotPage, ShouldBeEmpty)
		})

		Convey("matches ValidateRepo lexical placement when lastRepo is missing or non-repo on unbounded calls", func() {
			lexKeys := []string{"org/stray"}
			for _, repo := range []string{"a-b", "a", "a/b", "b"} {
				addCatalogRepoKeys(&lexKeys, repo, true)
			}

			refDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: lexKeys}
			refStore := newRefCatalogValidateImageStore(t, refDrv)
			s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: lexKeys}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

			for _, missingLast := range []string{"a-c", "org", "zzz"} {
				want, wantMore, refErr := refStore.GetNextRepositories(missingLast, -1, acceptAllCatalogRepos)
				So(refErr, ShouldBeNil)

				s3Drv.listCalls.Store(0)

				got, gotMore, s3Err := s3Store.GetNextRepositories(missingLast, -1, acceptAllCatalogRepos)
				So(s3Err, ShouldBeNil)
				So(gotMore, ShouldEqual, wantMore)
				So(got, ShouldResemble, want)

				So(s3Drv.listCalls.Load(), ShouldEqual, 0)
			}
		})

		Convey("applies filterFn and propagates filter errors without partial results", func() {
			s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

			onlySelected := func(repo string) (bool, error) {
				return repo == "a/b" || repo == "d", nil
			}

			got, more, err := s3Store.GetNextRepositories("", -1, onlySelected)
			So(err, ShouldBeNil)
			So(more, ShouldBeFalse)
			So(got, ShouldResemble, []string{"a/b", "d"})
			So(s3Drv.listCalls.Load(), ShouldEqual, 0)

			filterErr := errors.New("authz filter failed")
			page, more, err := s3Store.GetNextRepositories("", -1, func(repo string) (bool, error) {
				if repo == "b" {
					return false, filterErr
				}

				return true, nil
			})
			So(errors.Is(err, filterErr), ShouldBeTrue)
			So(more, ShouldBeFalse)
			So(page, ShouldBeEmpty)
		})
	})
}

func TestS3CatalogWalkNonCanonicalKeysAndBoundaries(t *testing.T) {
	Convey("S3 single-walk GetNextRepositories handles empty stores, errors, and noncanonical keys", t, func() {
		Convey("returns empty slice without error on an absent or empty store root", func() {
			s3Drv := &fakeCatalogFlatStoreDriver{
				rootDir:    "/zot",
				emptyStore: true,
			}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

			repos, more, err := s3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(more, ShouldBeFalse)
			So(repos, ShouldBeEmpty)
		})

		Convey("fails closed on root and mid-walk storage errors without returning partial pages", func() {
			keys := []string{}
			addCatalogRepoKeys(&keys, "a", true)
			addCatalogRepoKeys(&keys, "b", true)

			for _, errCase := range []struct {
				raw      error
				sentinel error
			}{
				{
					raw:      errors.New("transient s3 walk failure"),
					sentinel: zerr.ErrStorageTransient,
				},
				{
					raw:      awserr.New("AccessDenied", "access denied", nil),
					sentinel: zerr.ErrStoragePermanent,
				},
			} {
				rootDrv := &fakeCatalogFlatStoreDriver{
					rootDir: "/zot",
					keys:    keys,
					walkErr: errCase.raw,
				}
				rootStore := newFakeCatalogS3ImageStore(t, rootDrv)

				repos, more, err := rootStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
				So(errors.Is(err, errCase.sentinel), ShouldBeTrue)
				So(more, ShouldBeFalse)
				So(repos, ShouldBeEmpty)

				midDrv := &fakeCatalogFlatStoreDriver{
					rootDir:         "/zot",
					keys:            keys,
					walkErr:         errCase.raw,
					walkErrAfterKey: "a/oci-layout",
				}
				midStore := newFakeCatalogS3ImageStore(t, midDrv)

				repos, more, err = midStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
				So(errors.Is(err, errCase.sentinel), ShouldBeTrue)
				So(more, ShouldBeFalse)
				So(repos, ShouldBeEmpty)
			}

			// A mid-walk PathNotFoundError on a non-empty root is reclassified Transient.
			missingDrv := &fakeCatalogFlatStoreDriver{
				rootDir:         "/zot",
				keys:            keys,
				walkErr:         storagedriver.PathNotFoundError{Path: "/zot/a"},
				walkErrAfterKey: "a/oci-layout",
			}
			missingStore := newFakeCatalogS3ImageStore(t, missingDrv)

			repos, more, err := missingStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(errors.Is(err, zerr.ErrStorageTransient), ShouldBeTrue)
			So(more, ShouldBeFalse)
			So(repos, ShouldBeEmpty)
		})

		Convey("ignores noncanonical keys and preserves canonical repositories", func() {
			keys := []string{
				"dup-slash//index.json",
				"dup-slash//oci-layout",
				"dot-seg/./index.json",
				"dot-seg/./oci-layout",
				"parent-seg/sub/../index.json",
				"parent-seg/sub/../oci-layout",
			}
			addCatalogRepoKeys(&keys, "valid", true)

			s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)

			repos, more, err := s3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(more, ShouldBeFalse)
			So(repos, ShouldResemble, []string{"valid"})
			So(s3Drv.listCalls.Load(), ShouldEqual, 0)
		})

		Convey("canonical repositories survive malformed stray keys without duplicating entries", func() {
			keys := []string{
				"a/./z/stray",
				"a//z/stray",
				"a/b/../z/stray",
			}
			for _, repo := range []string{"a", "a/b", "a/z", "b"} {
				addCatalogRepoKeys(&keys, repo, true)
			}

			refDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			refStore := newRefCatalogValidateImageStore(t, refDrv)
			refGot, _, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(refGot, ShouldResemble, []string{"a", "a/z", "a/b", "a/z", "b"})

			s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: keys}
			s3Store := newFakeCatalogS3ImageStore(t, s3Drv)
			got, more, err := s3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(more, ShouldBeFalse)
			So(got, ShouldResemble, []string{"a", "a/b", "a/z", "b"})
			So(s3Drv.listCalls.Load(), ShouldEqual, 0)
		})

		Convey("rejected nonconforming parents expose valid layouts under their blobs subtree", func() {
			fixtures := []struct {
				name string
				keys []string
			}{
				{
					name: "suffix oci-layout marker",
					keys: []string{
						"a/index.json",
						"a/xoci-layout",
						"a/blobs/index.json",
						"a/blobs/oci-layout",
					},
				},
				{
					name: "directory oci-layout marker",
					keys: []string{
						"a/index.json",
						"a/oci-layout/child",
						"a/blobs/index.json",
						"a/blobs/oci-layout",
					},
				},
			}

			for _, fixture := range fixtures {
				Convey(fixture.name, func() {
					refDrv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: fixture.keys}
					refStore := newRefCatalogValidateImageStore(t, refDrv)
					refGot, _, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
					So(err, ShouldBeNil)
					So(refGot, ShouldResemble, []string{"a"})

					s3Drv := &fakeCatalogFlatStoreDriver{rootDir: "/zot", keys: fixture.keys}
					s3Store := newFakeCatalogS3ImageStore(t, s3Drv)
					got, more, err := s3Store.GetNextRepositories("", -1, acceptAllCatalogRepos)
					So(err, ShouldBeNil)
					So(more, ShouldBeFalse)
					So(got, ShouldResemble, []string{"a/blobs"})
					So(s3Drv.listCalls.Load(), ShouldEqual, 0)
				})
			}
		})
	})
}

func TestS3CatalogBoundedNamespaceTailFailure(t *testing.T) {
	Convey("Bounded S3 GetNextRepositories stops early without scanning an unresolved namespace", t, func() {
		keys := []string{}
		for _, repo := range []string{"org/a", "org/b", "org/c"} {
			addCatalogRepoKeys(&keys, repo, false)
		}

		for i := range 996 {
			keys = append(keys, fmt.Sprintf("org/b/zz/%04d", i))
		}

		refDrv := &fakeCatalogFlatStoreDriver{
			rootDir:         "/zot",
			keys:            keys,
			walkErr:         errors.New("later page unavailable"),
			walkErrAfterKey: "org/b/zz/0995",
		}
		refStore := newRefCatalogValidateImageStore(t, refDrv)
		wantPage, wantMore, wantErr := refStore.GetNextRepositories("", 1, acceptAllCatalogRepos)
		So(wantErr, ShouldBeNil)
		So(wantMore, ShouldBeTrue)
		So(wantPage, ShouldResemble, []string{"org/a"})

		s3Drv := &fakeCatalogFlatStoreDriver{
			rootDir:         "/zot",
			keys:            keys,
			walkErr:         errors.New("later page unavailable"),
			walkErrAfterKey: "org/b/zz/0995",
		}
		s3Store := newFakeCatalogS3ImageStore(t, s3Drv)
		page, more, err := s3Store.GetNextRepositories("", 1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(more, ShouldBeTrue)
		So(page, ShouldResemble, []string{"org/a"})
		So(len(s3Drv.visited), ShouldEqual, len(refDrv.visited))
	})
}

func TestS3CatalogCursorValidationAndFallback(t *testing.T) {
	keys := []string{
		"a-b/index.json", "a-b/oci-layout",
		"a/index.json", "a/oci-layout",
		"a/b/index.json", "a/b/oci-layout",
		"a/blobs/nested/index.json", "a/blobs/nested/oci-layout",
		"directory/index.json/child", "directory/oci-layout/child",
		"suffix/index.json", "suffix/xoci-layout",
		"z/index.json", "z/oci-layout",
	}

	cases := []struct {
		last string
		want []string
	}{
		{"", []string{"a-b", "a", "a/b", "z"}},
		{"a", []string{"a/b", "z"}},
		{"a/b", []string{"z"}},
		{"a/blobs/nested", []string{"z"}},
		{"directory", []string{"z"}},
		{"suffix", []string{"z"}},
		{"a-c", []string{"a/b", "z"}},
		{"a//b", []string{"a/b", "z"}},
		{"zzz", []string{}},
	}

	for _, tc := range cases {
		t.Run(tc.last, func(t *testing.T) {
			Convey("Unbounded S3 cursor membership comes from emitted repositories", t, func() {
				drv := &fakeCatalogFlatStoreDriver{
					rootDir: "/zot",
					keys:    keys,
					statErr: map[string]error{
						"/zot/a/index.json": errors.New("unexpected cursor probe"),
					},
				}
				store := newFakeCatalogS3ImageStore(t, drv)
				got, more, err := store.GetNextRepositories(tc.last, -1, acceptAllCatalogRepos)
				So(err, ShouldBeNil)
				So(more, ShouldBeFalse)
				So(got, ShouldResemble, tc.want)
				So(drv.listCalls.Load(), ShouldEqual, 0)
				So(drv.statCalls.Load(), ShouldEqual, 0)
			})
		})
	}

	t.Run("missing-cursor-keeps-earlier-lexical-greater", func(t *testing.T) {
		Convey("Missing cursor retains lexically greater repos emitted before its position", t, func() {
			missingAKeys := []string{
				"a-b/index.json", "a-b/oci-layout",
				"a/b/index.json", "a/b/oci-layout",
				"z/index.json", "z/oci-layout",
			}
			drv := &fakeCatalogFlatStoreDriver{
				rootDir: "/zot",
				keys:    missingAKeys,
			}
			store := newFakeCatalogS3ImageStore(t, drv)
			got, more, err := store.GetNextRepositories("a", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(more, ShouldBeFalse)
			So(got, ShouldResemble, []string{"a-b", "a/b", "z"})
			So(drv.listCalls.Load(), ShouldEqual, 0)
			So(drv.statCalls.Load(), ShouldEqual, 0)
		})
	})
}

func TestS3CatalogRelPath(t *testing.T) {
	cases := []struct {
		name    string
		rootDir string
		target  string
		want    string
		wantOK  bool
	}{
		{name: "root-slash", rootDir: "/", target: "/a/index.json", want: "a/index.json", wantOK: true},
		{name: "root-prefix", rootDir: "/registry", target: "/registry/a/index.json", want: "a/index.json", wantOK: true},
		{
			name: "root-trailing-slash", rootDir: "/registry/", target: "/registry/a/index.json",
			want: "a/index.json", wantOK: true,
		},
		{name: "root-empty", rootDir: "", target: "a/index.json", want: "a/index.json", wantOK: true},
		{name: "root-dot", rootDir: ".", target: "a/index.json", want: "a/index.json", wantOK: true},
		{name: "root-relative", rootDir: "registry", target: "registry/a/index.json", want: "a/index.json", wantOK: true},
		{name: "backslash-preserved-under-slash", rootDir: "/", target: `/a\index.json`, want: `a\index.json`, wantOK: true},
		{
			name: "backslash-preserved-under-prefix", rootDir: "/registry", target: `/registry/a\index.json`,
			want: `a\index.json`, wantOK: true,
		},
		{name: "outside-prefix", rootDir: "/registry", target: "/registry2/a/index.json", wantOK: false},
		{name: "outside-root", rootDir: "/registry", target: "/other/a/index.json", wantOK: false},
		{name: "exact-root-slash", rootDir: "/", target: "/", wantOK: false},
		{name: "exact-root-prefix", rootDir: "/registry", target: "/registry", wantOK: false},
		{name: "abs-target-relative-root", rootDir: ".", target: "/a/index.json", wantOK: false},
		{name: "rel-target-slash-root", rootDir: "/", target: "a/index.json", wantOK: false},
		{name: "noncanonical-double-slash", rootDir: "/", target: "/a//index.json", wantOK: false},
		{name: "noncanonical-dot", rootDir: "/", target: "/a/./index.json", wantOK: false},
		{name: "traversal-under-dot-root", rootDir: ".", target: "../escape", wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := relPath(tc.rootDir, tc.target)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("relPath(%q, %q) = (%q, %v), want (%q, %v)",
					tc.rootDir, tc.target, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestS3CatalogBackslashKeysDoNotInventRepos(t *testing.T) {
	keys := []string{
		`a\index.json`,
		`a\oci-layout`,
		`a\b\index.json`,
		`a\b\oci-layout`,
		`org/a\index.json`,
		`org/a\oci-layout`,
		"real/index.json",
		"real/oci-layout",
	}

	for _, rootDir := range []string{"/", "/zot"} {
		t.Run("root="+rootDir, func(t *testing.T) {
			Convey("Backslash S3 keys are never split into catalog repositories", t, func() {
				drv := &fakeCatalogFlatStoreDriver{
					rootDir: rootDir,
					keys:    keys,
				}
				store := newFakeCatalogS3ImageStore(t, drv)
				got, more, err := store.GetNextRepositories("", -1, acceptAllCatalogRepos)
				So(err, ShouldBeNil)
				So(more, ShouldBeFalse)
				So(got, ShouldResemble, []string{"real"})
				So(drv.listCalls.Load(), ShouldEqual, 0)
				So(drv.statCalls.Load(), ShouldEqual, 0)
			})
		})
	}
}

func TestS3CatalogWalkFilterErrorsOnDeferredResolve(t *testing.T) {
	const rootDir = "/registry"

	filterErr := errors.New("filter aborted")

	cases := []struct {
		name     string
		keys     []string
		failRepo string
	}{
		{
			name: "pending-child-in-resolveRepo",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"a/index.json",
				"a/oci-layout",
			},
			failRepo: "a/b",
		},
		{
			name: "pop-until-sibling",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"c/index.json",
				"c/oci-layout",
			},
			failRepo: "a/b",
		},
		{
			name: "root-level-file-pops-parent",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"z-root-stray",
			},
			failRepo: "a/b",
		},
		{
			name: "on-dir-past-oci-layout",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"a/z/placeholder",
			},
			failRepo: "a/b",
		},
		{
			name: "on-file-past-oci-layout",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"a/z-stray",
			},
			failRepo: "a/b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			Convey("filterFn error stops deferred flush immediately", t, func() {
				drv := &fakeCatalogFlatStoreDriver{
					rootDir: rootDir,
					keys:    tc.keys,
				}
				store := newFakeCatalogS3ImageStore(t, drv)

				_, more, err := store.GetNextRepositories("", -1, func(repo string) (bool, error) {
					if repo == tc.failRepo {
						return false, filterErr
					}

					return true, nil
				})
				So(err, ShouldEqual, filterErr)
				So(more, ShouldBeFalse)
			})
		})
	}
}

func TestS3CatalogWalkDirectoryPrefixResolvesIncompleteNamespaceImmediately(t *testing.T) {
	const rootDir = "/zot"

	for _, tc := range []struct {
		name      string
		subdir    string
		probeKey  string
		wantRepos []string
	}{
		{
			name:      "oci-subtree",
			subdir:    "a/oci/app",
			probeKey:  "a/oci/app/oci-layout",
			wantRepos: []string{"a/b", "a/oci/app"},
		},
		{
			name:      "oci-layout-subtree",
			subdir:    "a/oci-layout/app",
			probeKey:  "a/oci-layout/app/oci-layout",
			wantRepos: []string{"a/b", "a/oci-layout/app"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var keys []string
			addCatalogRepoKeys(&keys, "a/b", false)
			addCatalogRepoKeys(&keys, tc.subdir, false)

			var (
				emitted          []string
				emittedAtProbe   []string
				observedProbeKey bool
			)

			drv := &fakeCatalogFlatStoreDriver{
				rootDir: rootDir,
				keys:    keys,
				onVisitFile: func(key string) {
					if key == tc.probeKey {
						observedProbeKey = true
						emittedAtProbe = slices.Clone(emitted)
					}
				},
			}

			err := New(drv).WalkRepos(rootDir, func(repo string) error {
				emitted = append(emitted, repo)

				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			if !observedProbeKey {
				t.Fatalf("did not observe probe key %q", tc.probeKey)
			}

			// Entering "a/oci/..." or "a/oci-layout/..." via the first file under
			// tc.subdir must immediately resolve incomplete namespace "a" and emit
			// buffered child "a/b" before visiting probeKey.
			wantBeforeProbe := []string{"a/b"}
			if !slices.Equal(emittedAtProbe, wantBeforeProbe) {
				t.Fatalf("emitted before %q = %v, want %v (namespace remained buffered)",
					tc.probeKey, emittedAtProbe, wantBeforeProbe)
			}

			if !slices.Equal(emitted, tc.wantRepos) {
				t.Fatalf("final emitted = %v, want %v", emitted, tc.wantRepos)
			}
		})
	}

	// Negative control: subtrees whose prefix sorts before "oci-layout"
	// ("oci-a/", "oci-l/") must NOT resolve "a" early so a real repo "a"
	// still emits before those children and filters out "a/blobs".
	t.Run("prefix-before-oci-layout-waits-for-parent", func(t *testing.T) {
		var keys []string
		addCatalogRepoKeys(&keys, "a", false)
		addCatalogRepoKeys(&keys, "a/blobs", false)
		addCatalogRepoKeys(&keys, "a/oci-a/app", false)
		addCatalogRepoKeys(&keys, "a/oci-l/app", false)
		addCatalogRepoKeys(&keys, "a/oci/app", false)

		drv := &fakeCatalogFlatStoreDriver{rootDir: rootDir, keys: keys}
		store := newFakeCatalogS3ImageStore(t, drv)

		repos, more, err := store.GetNextRepositories("", -1, acceptAllCatalogRepos)
		if err != nil {
			t.Fatal(err)
		}

		if more {
			t.Fatalf("more = true, want false")
		}

		want := []string{"a", "a/oci-a/app", "a/oci-l/app", "a/oci/app"}
		if !slices.Equal(repos, want) {
			t.Fatalf("repositories = %v, want %v", repos, want)
		}

		refDrv := &fakeCatalogFlatStoreDriver{rootDir: rootDir, keys: keys}
		refStore := newRefCatalogValidateImageStore(t, refDrv)

		refRepos, refMore, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
		if err != nil {
			t.Fatal(err)
		}

		if refMore || !slices.Equal(repos, refRepos) {
			t.Fatalf("S3 repos = (%v, %v), reference repos = (%v, %v)", repos, more, refRepos, refMore)
		}
	})
}

func TestS3CatalogWalkControlErrorsStopWalk(t *testing.T) {
	t.Parallel()

	const rootDir = "/zot"

	cases := []struct {
		name           string
		keys           []string
		returnErr      error
		wantCatalogErr error
	}{
		{
			name: "ErrSkipDir-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr:      storagedriver.ErrSkipDir,
			wantCatalogErr: storagedriver.ErrSkipDir,
		},
		{
			name: "ErrFilledBuffer-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr:      storagedriver.ErrFilledBuffer,
			wantCatalogErr: storagedriver.ErrFilledBuffer,
		},
		{
			name: "EOF-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr:      io.EOF,
			wantCatalogErr: nil,
		},
		{
			name: "ErrSkipDir-during-finish",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"a/c/index.json", "a/c/oci-layout",
			},
			returnErr:      storagedriver.ErrSkipDir,
			wantCatalogErr: storagedriver.ErrSkipDir,
		},
	}

	for _, tc := range cases {
		t.Run("WalkRepos/"+tc.name, func(t *testing.T) {
			drv := &fakeCatalogFlatStoreDriver{rootDir: rootDir, keys: tc.keys}
			calls := 0

			err := New(drv).WalkRepos(rootDir, func(string) error {
				calls++

				return tc.returnErr
			})
			if !errors.Is(err, tc.returnErr) {
				t.Fatalf("WalkRepos error = %v, want %v", err, tc.returnErr)
			}

			if calls != 1 {
				t.Fatalf("emit calls = %d, want 1", calls)
			}
		})

		t.Run("GetNextRepositories/"+tc.name, func(t *testing.T) {
			drv := &fakeCatalogFlatStoreDriver{rootDir: rootDir, keys: tc.keys}
			store := newFakeCatalogS3ImageStore(t, drv)
			calls := 0

			repos, more, err := store.GetNextRepositories("", -1, func(string) (bool, error) {
				calls++

				return false, tc.returnErr
			})
			if !errors.Is(err, tc.wantCatalogErr) {
				t.Fatalf("GetNextRepositories error = %v, want %v", err, tc.wantCatalogErr)
			}

			if len(repos) != 0 || more {
				t.Fatalf("got (%v, %v), want ([], false)", repos, more)
			}

			if calls != 1 {
				t.Fatalf("filter calls = %d, want 1", calls)
			}
		})
	}
}
