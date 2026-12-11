package imagestore

import (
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

	"github.com/distribution/distribution/v3/registry/storage/driver"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// fakeCatalogFlatWalkDriver models the S3 storage driver's flat ListObjectsV2
// walk: object keys are sorted in strict UTF-8 lexicographical order, ancestor
// directories are synthesized before their descendants, ErrSkipDir skips the
// current directory subtree, and any other non-nil callback error halts the
// walk immediately. Setting name to something other than "s3" exercises the
// reference ValidateRepo path against the exact same object set.
type fakeCatalogFlatWalkDriver struct {
	storageTypes.Driver

	name            string
	rootDir         string
	keys            []string // relative object paths (no leading slash)
	walkErr         error
	walkErrAfterKey string // if set, return walkErr after visiting this key
	wrapEOFInDriver bool   // if true, wrap callback io.EOF in driver.Error
	statErr         map[string]error
	listCalls       atomic.Int64
	statCalls       atomic.Int64
	visited         []string
	emptyStore      bool
}

func (d *fakeCatalogFlatWalkDriver) Name() string { return d.name }

func (d *fakeCatalogFlatWalkDriver) EnsureDir(string) error { return nil }

func (d *fakeCatalogFlatWalkDriver) List(dir string) ([]string, error) {
	d.listCalls.Add(1)

	if d.emptyStore {
		return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: dir})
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
		return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: dir})
	}

	sort.Strings(out)

	return out, nil
}

func (d *fakeCatalogFlatWalkDriver) Stat(target string) (driver.FileInfo, error) {
	d.statCalls.Add(1)

	if err, ok := d.statErr[target]; ok {
		return nil, err
	}

	if d.emptyStore {
		return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: target})
	}

	rel := strings.TrimPrefix(strings.TrimPrefix(target, d.rootDir), "/")
	if rel == "" {
		if len(d.keys) == 0 {
			return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: target})
		}

		return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: target, IsDir: true}}, nil
	}

	for _, key := range d.keys {
		if key == rel {
			return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: target, IsDir: false}}, nil
		}

		if strings.HasPrefix(key, rel+"/") {
			return driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{Path: target, IsDir: true}}, nil
		}
	}

	return nil, errclass.MarkMissing(driver.PathNotFoundError{Path: target})
}

func (d *fakeCatalogFlatWalkDriver) Walk(dir string, walkFn driver.WalkFn) error {
	if d.walkErr != nil && d.walkErrAfterKey == "" {
		return d.walkErr
	}

	if d.emptyStore || len(d.keys) == 0 {
		return errclass.MarkMissing(driver.PathNotFoundError{Path: dir})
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

				fi := driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{
					Path:    fullDir,
					IsDir:   true,
					ModTime: time.Unix(0, 0),
				}}

				err := walkFn(fi)
				if errors.Is(err, driver.ErrSkipDir) {
					skipPrefix = dirRel
					prevDir = strings.Join(currParts[:i], "/")

					break
				}

				if err != nil {
					if d.wrapEOFInDriver && errors.Is(err, io.EOF) {
						return driver.Error{DriverName: d.name, Detail: err}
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

		fi := driver.FileInfoInternal{FileInfoFields: driver.FileInfoFields{
			Path:    fullFile,
			IsDir:   false,
			ModTime: time.Unix(0, 0),
		}}

		if err := walkFn(fi); err != nil {
			if errors.Is(err, driver.ErrSkipDir) {
				skipPrefix = path.Dir(key)

				continue
			}

			if d.wrapEOFInDriver && errors.Is(err, io.EOF) {
				return driver.Error{DriverName: d.name, Detail: err}
			}

			return err
		}

		if d.walkErr != nil && d.walkErrAfterKey == key {
			return d.walkErr
		}
	}

	return nil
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

func newFakeCatalogS3ImageStore(t *testing.T, drv *fakeCatalogFlatWalkDriver) storageTypes.ImageStore {
	t.Helper()

	return NewImageStore(drv.rootDir, t.TempDir(), false, false, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, drv, nil, nil, nil)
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

		refDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: keys}
		refStore := newFakeCatalogS3ImageStore(t, refDrv)

		want, wantMore, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(wantMore, ShouldBeFalse)
		So(refDrv.listCalls.Load(), ShouldBeGreaterThan, 0)

		s3Drv := &fakeCatalogFlatWalkDriver{name: storageConstants.S3StorageDriverName, rootDir: "/zot", keys: keys}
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

		dmRefDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: dirMarkerKeys}
		dmRefStore := newFakeCatalogS3ImageStore(t, dmRefDrv)
		dmRefGot, _, err := dmRefStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
		So(err, ShouldBeNil)
		So(dmRefGot, ShouldContain, "dirmarker")

		dmS3Drv := &fakeCatalogFlatWalkDriver{
			name:    storageConstants.S3StorageDriverName,
			rootDir: "/zot",
			keys:    dirMarkerKeys,
		}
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

		Convey("walkS3Catalog stops via io.EOF (including wrapped driver.Error) and handles finish() errors", func() {
			s3Drv := &fakeCatalogFlatWalkDriver{
				name:            storageConstants.S3StorageDriverName,
				rootDir:         "/zot",
				keys:            keys,
				wrapEOFInDriver: true,
			}
			s3Store, ok := newFakeCatalogS3ImageStore(t, s3Drv).(*ImageStore)
			So(ok, ShouldBeTrue)

			var seen []string

			err := s3Store.walkS3Catalog(func(repo string) error {
				if len(seen) == 1 {
					return io.EOF
				}

				seen = append(seen, repo)

				return nil
			})
			var drvErr driver.Error

			So(errors.As(err, &drvErr), ShouldBeTrue)
			So(errors.Is(drvErr.Detail, io.EOF), ShouldBeTrue)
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

			finishDrv := &fakeCatalogFlatWalkDriver{
				name:    storageConstants.S3StorageDriverName,
				rootDir: "/zot",
				keys:    pendingKeys,
			}
			finishStore, ok := newFakeCatalogS3ImageStore(t, finishDrv).(*ImageStore)
			So(ok, ShouldBeTrue)

			var flushed []string

			err = finishStore.walkS3Catalog(func(repo string) error {
				if len(flushed) == 1 {
					return io.EOF
				}

				flushed = append(flushed, repo)

				return nil
			})
			So(errors.Is(err, io.EOF), ShouldBeTrue)
			So(flushed, ShouldResemble, []string{"org/a"})
			So(finishDrv.listCalls.Load(), ShouldEqual, 0)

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
			refDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: keys}
			refStore := newFakeCatalogS3ImageStore(t, refDrv)
			s3Drv := &fakeCatalogFlatWalkDriver{
				name:    storageConstants.S3StorageDriverName,
				rootDir: "/zot",
				keys:    keys,
			}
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

			refDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: lexKeys}
			refStore := newFakeCatalogS3ImageStore(t, refDrv)
			s3Drv := &fakeCatalogFlatWalkDriver{name: storageConstants.S3StorageDriverName, rootDir: "/zot", keys: lexKeys}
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
			s3Drv := &fakeCatalogFlatWalkDriver{
				name:    storageConstants.S3StorageDriverName,
				rootDir: "/zot",
				keys:    keys,
			}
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
			s3Drv := &fakeCatalogFlatWalkDriver{
				name:       storageConstants.S3StorageDriverName,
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

			for _, walkErr := range []error{
				errclass.MarkTransient(errors.New("transient s3 walk failure")),
				errclass.MarkPermanent(errors.New("permanent s3 walk failure")),
			} {
				rootDrv := &fakeCatalogFlatWalkDriver{
					name:    storageConstants.S3StorageDriverName,
					rootDir: "/zot",
					keys:    keys,
					walkErr: walkErr,
				}
				rootStore := newFakeCatalogS3ImageStore(t, rootDrv)

				repos, more, err := rootStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
				So(errors.Is(err, walkErr), ShouldBeTrue)
				So(more, ShouldBeFalse)
				So(repos, ShouldBeEmpty)

				midDrv := &fakeCatalogFlatWalkDriver{
					name:            storageConstants.S3StorageDriverName,
					rootDir:         "/zot",
					keys:            keys,
					walkErr:         walkErr,
					walkErrAfterKey: "a/oci-layout",
				}
				midStore := newFakeCatalogS3ImageStore(t, midDrv)

				repos, more, err = midStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
				So(errors.Is(err, walkErr), ShouldBeTrue)
				So(more, ShouldBeFalse)
				So(repos, ShouldBeEmpty)
			}

			// A mid-walk PathNotFoundError on a non-empty root is reclassified Transient.
			missingDrv := &fakeCatalogFlatWalkDriver{
				name:            storageConstants.S3StorageDriverName,
				rootDir:         "/zot",
				keys:            keys,
				walkErr:         errclass.MarkMissing(driver.PathNotFoundError{Path: "/zot/a"}),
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

			s3Drv := &fakeCatalogFlatWalkDriver{name: storageConstants.S3StorageDriverName, rootDir: "/zot", keys: keys}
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

			refDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: keys}
			refStore := newFakeCatalogS3ImageStore(t, refDrv)
			refGot, _, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
			So(err, ShouldBeNil)
			So(refGot, ShouldResemble, []string{"a", "a/z", "a/b", "a/z", "b"})

			s3Drv := &fakeCatalogFlatWalkDriver{name: storageConstants.S3StorageDriverName, rootDir: "/zot", keys: keys}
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
					refDrv := &fakeCatalogFlatWalkDriver{name: "reference-s3", rootDir: "/zot", keys: fixture.keys}
					refStore := newFakeCatalogS3ImageStore(t, refDrv)
					refGot, _, err := refStore.GetNextRepositories("", -1, acceptAllCatalogRepos)
					So(err, ShouldBeNil)
					So(refGot, ShouldResemble, []string{"a"})

					s3Drv := &fakeCatalogFlatWalkDriver{
						name:    storageConstants.S3StorageDriverName,
						rootDir: "/zot",
						keys:    fixture.keys,
					}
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

		refDrv := &fakeCatalogFlatWalkDriver{
			name:            "reference-s3",
			rootDir:         "/zot",
			keys:            keys,
			walkErr:         errors.New("later page unavailable"),
			walkErrAfterKey: "org/b/zz/0995",
		}
		refStore := newFakeCatalogS3ImageStore(t, refDrv)
		wantPage, wantMore, wantErr := refStore.GetNextRepositories("", 1, acceptAllCatalogRepos)
		So(wantErr, ShouldBeNil)
		So(wantMore, ShouldBeTrue)
		So(wantPage, ShouldResemble, []string{"org/a"})

		s3Drv := &fakeCatalogFlatWalkDriver{
			name:            storageConstants.S3StorageDriverName,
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
				drv := &fakeCatalogFlatWalkDriver{
					name: storageConstants.S3StorageDriverName, rootDir: "/zot", keys: keys,
					statErr: map[string]error{
						"/zot/a/index.json": errclass.MarkTransient(errors.New("unexpected cursor probe")),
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
			drv := &fakeCatalogFlatWalkDriver{
				name:    storageConstants.S3StorageDriverName,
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
			got, ok := s3CatalogRelPath(tc.rootDir, tc.target)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("s3CatalogRelPath(%q, %q) = (%q, %v), want (%q, %v)",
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
				drv := &fakeCatalogFlatWalkDriver{
					name:    storageConstants.S3StorageDriverName,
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
		name string
		keys []string
	}{
		{
			name: "pop-until-sibling",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"c/index.json",
				"c/oci-layout",
			},
		},
		{
			name: "on-dir-past-oci-layout",
			keys: []string{
				"a/b/index.json",
				"a/b/oci-layout",
				"a/z/placeholder",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			Convey("filterFn error stops deferred non-repo flush immediately", t, func() {
				drv := &fakeCatalogFlatWalkDriver{
					name:    storageConstants.S3StorageDriverName,
					rootDir: rootDir,
					keys:    tc.keys,
				}
				store := newFakeCatalogS3ImageStore(t, drv)

				_, more, err := store.GetNextRepositories("", -1, func(string) (bool, error) {
					return false, filterErr
				})
				So(err, ShouldEqual, filterErr)
				So(more, ShouldBeFalse)
			})
		})
	}
}
