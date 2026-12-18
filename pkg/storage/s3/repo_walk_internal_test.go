package s3

import (
	"context"
	"errors"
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

// fakeFlatStoreDriver models the distribution s3-aws driver's flat ListObjectsV2
// walk: object keys are sorted in strict UTF-8 lexicographical order, ancestor
// directories are synthesized before their descendants, ErrSkipDir skips the
// current directory subtree, and any other non-nil callback error halts the
// walk immediately.
type fakeFlatStoreDriver struct {
	mocks.StorageDriverMock

	rootDir         string
	keys            []string // relative object paths (no leading slash)
	walkErr         error
	walkErrAfterKey string // if set, return walkErr after visiting this key
	listCalls       atomic.Int64
	visited         []string
	emptyStore      bool
	onVisitFile     func(key string)
}

func (d *fakeFlatStoreDriver) Name() string { return storageConstants.S3StorageDriverName }

func (d *fakeFlatStoreDriver) List(_ context.Context, dir string) ([]string, error) {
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

	for _, k := range d.keys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}

		rest := strings.TrimPrefix(k, prefix)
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

func (d *fakeFlatStoreDriver) Stat(_ context.Context, target string) (storagedriver.FileInfo, error) {
	if d.emptyStore {
		return nil, storagedriver.PathNotFoundError{Path: target}
	}

	rel := strings.TrimPrefix(strings.TrimPrefix(target, d.rootDir), "/")
	if rel == "" {
		if len(d.keys) == 0 {
			return nil, storagedriver.PathNotFoundError{Path: target}
		}

		return storagedriver.FileInfoInternal{
			FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: true},
		}, nil
	}

	for _, k := range d.keys {
		if k == rel {
			return storagedriver.FileInfoInternal{
				FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: false},
			}, nil
		}

		if strings.HasPrefix(k, rel+"/") {
			return storagedriver.FileInfoInternal{
				FileInfoFields: storagedriver.FileInfoFields{Path: target, IsDir: true},
			}, nil
		}
	}

	return nil, storagedriver.PathNotFoundError{Path: target}
}

func (d *fakeFlatStoreDriver) Walk(
	_ context.Context, dir string, walkFn storagedriver.WalkFn, _ ...func(*storagedriver.WalkOptions),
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
			prevParts := splitRepoPath(prevDir)
			currParts := splitRepoPath(keyDir)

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

			return err
		}

		if d.walkErr != nil && d.walkErrAfterKey == key {
			return d.walkErr
		}
	}

	return nil
}

// nonRepoWalkerDriver hides storageTypes.RepoWalker while delegating all
// storageTypes.Driver methods to the wrapped driver, exercising imagestore's
// reference ValidateRepo path against the exact same object set.
type nonRepoWalkerDriver struct {
	storageTypes.Driver
}

func splitRepoPath(p string) []string {
	if p == "" || p == "." {
		return nil
	}

	return strings.Split(p, "/")
}

func addRepoKeys(keys *[]string, repo string, withBlob bool) {
	*keys = append(*keys,
		path.Join(repo, ispec.ImageIndexFile),
		path.Join(repo, ispec.ImageLayoutFile),
	)

	if withBlob {
		*keys = append(*keys, path.Join(repo, ispec.ImageBlobsDir, "sha256",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	}
}

func newFakeS3ImageStore(t *testing.T, drv *fakeFlatStoreDriver) storageTypes.ImageStore {
	t.Helper()

	return NewImageStore(drv.rootDir, t.TempDir(), false, false, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, drv, nil, nil, nil)
}

func newRefValidateImageStore(t *testing.T, drv *fakeFlatStoreDriver) storageTypes.ImageStore {
	t.Helper()

	return imagestore.NewImageStore(drv.rootDir, t.TempDir(), false, false, zlog.NewTestLogger(),
		monitoring.NewNopMetricServer(), nil, &nonRepoWalkerDriver{Driver: New(drv)}, nil, nil, nil)
}

func TestS3RepoWalkParityAndZeroPerDirLists(t *testing.T) {
	Convey("S3 single-walk GetRepositories matches ValidateRepo order with zero per-directory List calls", t, func() {
		var keys []string

		// Root-level stray files must not make root a repository.
		keys = append(keys, ispec.ImageIndexFile, ispec.ImageLayoutFile)

		// Hyphen vs slash ordering: "a-b" < "a" (since '-' < '/'), plus 3-level nesting.
		addRepoKeys(&keys, "a-b", true)
		addRepoKeys(&keys, "a", true)
		addRepoKeys(&keys, "a/b", true)
		addRepoKeys(&keys, "a/b/a", false)
		addRepoKeys(&keys, "a/b/z", false)
		addRepoKeys(&keys, "a/blobs2", false)
		addRepoKeys(&keys, "a/z", true)
		addRepoKeys(&keys, "a0", false)

		// Adversarial markers under a repo's blobs/ dir must be ignored.
		addRepoKeys(&keys, "a/blobs", false)
		addRepoKeys(&keys, "a/blobs/nested", false)

		// "org" is not a repo, so "org/blobs" IS a valid repository.
		addRepoKeys(&keys, "org/blobs", true)
		addRepoKeys(&keys, "org/team/app", true)

		// Upload and sync staging dirs must be ignored even if they contain marker files.
		addRepoKeys(&keys, "org/.uploads/tmp", false)
		addRepoKeys(&keys, "org/.sync/tmp", false)

		// Invalid repository names must be skipped.
		addRepoKeys(&keys, "invalid/UPPER", false)
		addRepoKeys(&keys, "lost+found", false)

		// Directories named index.json / oci-layout (not regular files) must not form a repo.
		keys = append(keys,
			"dir-markers/index.json/child",
			"dir-markers/oci-layout/child",
		)

		// Incomplete repositories missing one marker file.
		keys = append(keys,
			"incomplete-index/index.json",
			"incomplete-layout/oci-layout",
		)

		const rootDir = "/registry"

		s3Drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}

		s3Store := newFakeS3ImageStore(t, s3Drv)
		refStore := newRefValidateImageStore(t, refDrv)

		expected := []string{
			"a-b",
			"a",
			"a/b",
			"a/b/a",
			"a/b/z",
			"a/blobs2",
			"a/z",
			"a0",
			"org/blobs",
			"org/team/app",
		}

		// Real S3 List also returns directory common prefixes without file types.
		// The new walker deliberately rejects directories at marker names.
		// Compare traversal order below on fixtures without that validity change.
		repos, err := s3Store.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldResemble, expected)
		So(s3Drv.listCalls.Load(), ShouldEqual, 0)

		unfilteredRefRepos, err := refStore.GetRepositories()
		So(err, ShouldBeNil)
		So(unfilteredRefRepos, ShouldContain, "dir-markers")

		var cleanKeys []string
		for _, k := range keys {
			if !strings.HasPrefix(k, "dir-markers/") {
				cleanKeys = append(cleanKeys, k)
			}
		}

		refDrv.listCalls.Store(0)
		refDrv.keys = cleanKeys
		refRepos, err := refStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldResemble, refRepos)
		So(refDrv.listCalls.Load(), ShouldBeGreaterThan, int64(len(expected)))
	})
}

func TestS3RepoWalkNonCanonicalKeysAndBoundaries(t *testing.T) {
	const rootDir = "/registry"

	Convey("S3 GetRepositories ignores noncanonical object keys that clean to marker files", t, func() {
		keys := []string{
			// Repeated separators and dot components must not synthesize direct markers.
			"dup-slash//index.json",
			"dup-slash//oci-layout",
			"dot-seg/./index.json",
			"dot-seg/./oci-layout",
			"parent-seg/sub/../index.json",
			"parent-seg/sub/../oci-layout",
			// Canonical control repository must still be emitted.
			"valid/index.json",
			"valid/oci-layout",
		}

		drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		store := newFakeS3ImageStore(t, drv)

		repos, err := store.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldResemble, []string{"valid"})
		So(drv.listCalls.Load(), ShouldEqual, 0)

		refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		refStore := newRefValidateImageStore(t, refDrv)

		refRepos, err := refStore.GetRepositories()
		So(err, ShouldBeNil)
		So(refRepos, ShouldResemble, []string{"valid"})
	})

	Convey("Early-exit S3 iterators keep ValidateRepo", t, func() {
		var keys []string
		addRepoKeys(&keys, "a", true)
		addRepoKeys(&keys, "b", true)

		drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		store := newFakeS3ImageStore(t, drv)

		next, err := store.GetNextRepository(map[string]struct{}{})
		So(err, ShouldBeNil)
		So(next, ShouldEqual, "a")
		So(drv.visited, ShouldResemble, []string{"a"})
		So(drv.listCalls.Load(), ShouldBeGreaterThan, int64(0))

		drv.visited = nil
		drv.listCalls.Store(0)

		page, more, err := store.GetNextRepositories("", 1, func(string) (bool, error) { return true, nil })
		So(err, ShouldBeNil)
		So(more, ShouldBeTrue)
		So(page, ShouldResemble, []string{"a"})
		So(drv.visited, ShouldContain, "a/blobs")
		So(drv.listCalls.Load(), ShouldBeGreaterThan, int64(0))
	})

	Convey("S3 GetRepositories handles empty stores and fails closed on root and mid-walk errors", t, func() {
		emptyDrv := &fakeFlatStoreDriver{rootDir: rootDir, emptyStore: true}
		emptyStore := newFakeS3ImageStore(t, emptyDrv)

		repos, err := emptyStore.GetRepositories()
		So(err, ShouldBeNil)
		So(repos, ShouldBeEmpty)

		for _, tc := range []struct {
			err   error
			class error
		}{
			{awserr.New("SlowDown", "s3 throttled", nil), zerr.ErrStorageTransient},
			{awserr.New("AccessDenied", "s3 access denied", nil), zerr.ErrStoragePermanent},
		} {
			// Immediate root walk failure.
			errDrv := &fakeFlatStoreDriver{
				rootDir: rootDir,
				keys:    []string{"a/index.json", "a/oci-layout"},
				walkErr: tc.err,
			}
			errStore := newFakeS3ImageStore(t, errDrv)

			gotRepos, err := errStore.GetRepositories()
			So(errors.Is(err, tc.class), ShouldBeTrue)
			So(gotRepos, ShouldBeEmpty)

			// Late walk failure after emitting a valid repository discards partial results.
			lateDrv := &fakeFlatStoreDriver{
				rootDir:         rootDir,
				keys:            []string{"a/index.json", "a/oci-layout", "z/index.json", "z/oci-layout"},
				walkErr:         tc.err,
				walkErrAfterKey: "a/oci-layout",
			}
			lateStore := newFakeS3ImageStore(t, lateDrv)

			gotRepos, err = lateStore.GetRepositories()
			So(errors.Is(err, tc.class), ShouldBeTrue)
			So(gotRepos, ShouldBeEmpty)
		}
	})
}

func TestS3RepoWalkCanonicalReposSurviveMalformedKeys(t *testing.T) {
	const rootDir = "/registry"

	for _, stray := range []string{"a/./z/stray", "a//z/stray", "a/b/../z/stray"} {
		t.Run(stray, func(t *testing.T) {
			keys := []string{
				"a/index.json", "a/oci-layout",
				"a/b/index.json", "a/b/oci-layout",
				"a/z/index.json", "a/z/oci-layout",
				"b/index.json", "b/oci-layout",
				stray,
			}

			drv := &fakeFlatStoreDriver{
				rootDir: rootDir,
				keys:    keys,
			}
			store := newFakeS3ImageStore(t, drv)

			repos, err := store.GetRepositories()
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(repos, []string{"a", "a/b", "a/z", "b"}) {
				t.Fatalf("repositories = %v, want [a a/b a/z b]", repos)
			}

			if got := drv.listCalls.Load(); got != 0 {
				t.Fatalf("List calls = %d, want 0", got)
			}

			refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
			refStore := newRefValidateImageStore(t, refDrv)

			refRepos, err := refStore.GetRepositories()
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(refRepos, []string{"a", "a/z", "a/b", "a/z", "b"}) {
				t.Fatalf("reference repositories = %v, want [a a/z a/b a/z b]", refRepos)
			}
		})
	}
}

func TestS3RepoWalkRejectedParentExposesBlobsDescendants(t *testing.T) {
	const rootDir = "/registry"

	cases := []struct {
		name      string
		badMarker string
	}{
		{name: "suffix-marker", badMarker: "a/xoci-layout"},
		{name: "directory-marker", badMarker: "a/oci-layout/child"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := []string{
				"a/index.json",
				tc.badMarker,
				"a/blobs/index.json",
				"a/blobs/oci-layout",
			}

			s3Drv := &fakeFlatStoreDriver{
				rootDir: rootDir,
				keys:    keys,
			}
			s3Store := newFakeS3ImageStore(t, s3Drv)

			repos, err := s3Store.GetRepositories()
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(repos, []string{"a/blobs"}) {
				t.Fatalf("repositories = %v, want [a/blobs]", repos)
			}

			if got := s3Drv.listCalls.Load(); got != 0 {
				t.Fatalf("List calls = %d, want 0", got)
			}

			refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
			refStore := newRefValidateImageStore(t, refDrv)

			refRepos, err := refStore.GetRepositories()
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(refRepos, []string{"a"}) {
				t.Fatalf("reference repositories = %v, want [a]", refRepos)
			}
		})
	}
}

func TestFakeFlatStoreDriverSkipsTrailingSlashFileCallbacks(t *testing.T) {
	drv := &fakeFlatStoreDriver{
		rootDir: "/registry",
		keys:    []string{"empty/"},
	}

	var dirs, files []string

	err := New(drv).Walk("/registry", func(fi storagedriver.FileInfo) error {
		if fi.IsDir() {
			dirs = append(dirs, fi.Path())
		} else {
			files = append(files, fi.Path())
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(dirs, []string{"/registry/empty"}) {
		t.Fatalf("dir callbacks = %v, want [/registry/empty]", dirs)
	}

	if len(files) != 0 {
		t.Fatalf("file callbacks = %v, want none", files)
	}
}

func TestRelPath(t *testing.T) {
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
		{name: "empty-root-relative", rootDir: "", target: "a/index.json", want: "a/index.json", wantOK: true},
		{name: "dot-root-relative", rootDir: ".", target: "a/index.json", want: "a/index.json", wantOK: true},
		{name: "relative-root", rootDir: "registry", target: "registry/a/index.json", want: "a/index.json", wantOK: true},
		{name: "backslash-preserved-at-root", rootDir: "/", target: `/a\index.json`, want: `a\index.json`, wantOK: true},
		{
			name: "backslash-preserved-under-prefix", rootDir: "/registry", target: `/registry/a\index.json`,
			want: `a\index.json`, wantOK: true,
		},
		{name: "outside-prefix", rootDir: "/registry", target: "/registry2/a/index.json", wantOK: false},
		{name: "exact-root", rootDir: "/registry", target: "/registry", wantOK: false},
		{name: "slash-root-itself", rootDir: "/", target: "/", wantOK: false},
		{name: "slash-root-relative-target", rootDir: "/", target: "a/index.json", wantOK: false},
		{name: "dot-root-abs-target", rootDir: "", target: "/a/index.json", wantOK: false},
		{name: "dot-root-parent-traversal", rootDir: "", target: "../a/index.json", wantOK: false},
		{name: "noncanonical-dot", rootDir: "/registry", target: "/registry/a/./index.json", wantOK: false},
		{name: "noncanonical-double-slash", rootDir: "/registry", target: "/registry/a//index.json", wantOK: false},
		{name: "noncanonical-dotdot", rootDir: "/registry", target: "/registry/../a/index.json", wantOK: false},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, ok := relPath(testCase.rootDir, testCase.target)
			if ok != testCase.wantOK || got != testCase.want {
				t.Fatalf("relPath(%q, %q) = (%q, %v), want (%q, %v)",
					testCase.rootDir, testCase.target, got, ok, testCase.want, testCase.wantOK)
			}
		})
	}
}

func TestS3RepoWalkBackslashKeysDoNotInventRepos(t *testing.T) {
	for _, rootDir := range []string{"/", "/registry"} {
		t.Run(rootDir, func(t *testing.T) {
			drv := &fakeFlatStoreDriver{
				rootDir: rootDir,
				keys: []string{
					`a\index.json`,
					`a\oci-layout`,
					`a\b/index.json`,
					`a\b/oci-layout`,
					`org/a\index.json`,
					`org/a\oci-layout`,
					"real/index.json",
					"real/oci-layout",
				},
			}
			imgStore := newFakeS3ImageStore(t, drv)

			repos, err := imgStore.GetRepositories()
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(repos, []string{"real"}) {
				t.Fatalf("repositories = %v, want [real]", repos)
			}

			if got := drv.listCalls.Load(); got != 0 {
				t.Fatalf("List calls = %d, want 0", got)
			}
		})
	}
}

func TestS3RepoWalkNestedNonRepoAncestorPropagatesPending(t *testing.T) {
	const rootDir = "/registry"

	keys := []string{
		"a/b/c/index.json",
		"a/b/c/oci-layout",
		"a/b/z/placeholder",
		"a/index.json",
		"a/oci-layout",
	}

	drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
	imgStore := newFakeS3ImageStore(t, drv)

	repos, err := imgStore.GetRepositories()
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(repos, []string{"a", "a/b/c"}) {
		t.Fatalf("repositories = %v, want [a a/b/c]", repos)
	}

	refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
	refStore := newRefValidateImageStore(t, refDrv)

	refRepos, err := refStore.GetRepositories()
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(repos, refRepos) {
		t.Fatalf("S3 repos = %v, reference repos = %v", repos, refRepos)
	}
}

func TestS3RepoWalkDirectoryPrefixResolvesIncompleteNamespaceImmediately(t *testing.T) {
	const rootDir = "/registry"

	// In UTF-8 byte order, '/' (0x2F) > '-' (0x2D), so both "a/oci/..." and
	// "a/oci-layout/..." sort after the direct file "a/oci-layout". Entering
	// either subdirectory must resolve an incomplete "a" immediately rather
	// than buffering "a/b" (and every repo in those subtrees) until EOF.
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
			addRepoKeys(&keys, "a/b", false)
			addRepoKeys(&keys, tc.subdir, false)

			var (
				emitted          []string
				emittedAtProbe   []string
				observedProbeKey bool
			)

			drv := &fakeFlatStoreDriver{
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
		addRepoKeys(&keys, "a", false)
		addRepoKeys(&keys, "a/blobs", false)
		addRepoKeys(&keys, "a/oci-a/app", false)
		addRepoKeys(&keys, "a/oci-l/app", false)
		addRepoKeys(&keys, "a/oci/app", false)

		drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		store := newFakeS3ImageStore(t, drv)

		repos, err := store.GetRepositories()
		if err != nil {
			t.Fatal(err)
		}

		want := []string{"a", "a/oci-a/app", "a/oci-l/app", "a/oci/app"}
		if !slices.Equal(repos, want) {
			t.Fatalf("repositories = %v, want %v", repos, want)
		}

		refDrv := &fakeFlatStoreDriver{rootDir: rootDir, keys: keys}
		refStore := newRefValidateImageStore(t, refDrv)

		refRepos, err := refStore.GetRepositories()
		if err != nil {
			t.Fatal(err)
		}

		if !slices.Equal(repos, refRepos) {
			t.Fatalf("S3 repos = %v, reference repos = %v", repos, refRepos)
		}
	})
}

func TestS3WalkReposEmitErrorStopsWalk(t *testing.T) {
	const rootDir = "/registry"

	errStop := errors.New("stop walk")

	cases := []struct {
		name     string
		keys     []string
		failRepo string
	}{
		{
			name:     "direct-emit-in-resolveRepo",
			keys:     []string{"a/index.json", "a/oci-layout", "b/index.json", "b/oci-layout"},
			failRepo: "a",
		},
		{
			name: "pending-child-in-resolveRepo",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"a/index.json", "a/oci-layout",
			},
			failRepo: "a/b",
		},
		{
			name: "onDir-resolves-incomplete-parent",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"a/oci/app/index.json", "a/oci/app/oci-layout",
			},
			failRepo: "a/b",
		},
		{
			name: "onFile-resolves-incomplete-parent",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"a/z-stray",
			},
			failRepo: "a/b",
		},
		{
			name: "popUntil-on-sibling-resolves-incomplete-parent",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			failRepo: "a/b",
		},
		{
			name: "root-level-file-pops-incomplete-parent",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"z-root-stray",
			},
			failRepo: "a/b",
		},
		{
			name:     "finish-at-EOF-resolves-incomplete-parent",
			keys:     []string{"a/b/index.json", "a/b/oci-layout"},
			failRepo: "a/b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: tc.keys}

			err := New(drv).WalkRepos(rootDir, func(repo string) error {
				if repo == tc.failRepo {
					return errStop
				}

				return nil
			})
			if !errors.Is(err, errStop) {
				t.Fatalf("WalkRepos error = %v, want %v", err, errStop)
			}
		})
	}
}

func TestS3WalkReposControlErrorsStopWalk(t *testing.T) {
	t.Parallel()

	const rootDir = "/zot"

	cases := []struct {
		name      string
		keys      []string
		returnErr error
	}{
		{
			name: "ErrSkipDir-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr: storagedriver.ErrSkipDir,
		},
		{
			name: "ErrFilledBuffer-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr: storagedriver.ErrFilledBuffer,
		},
		{
			name: "EOF-during-walk",
			keys: []string{
				"a/index.json", "a/oci-layout",
				"z/index.json", "z/oci-layout",
			},
			returnErr: io.EOF,
		},
		{
			name: "ErrSkipDir-during-finish",
			keys: []string{
				"a/b/index.json", "a/b/oci-layout",
				"a/c/index.json", "a/c/oci-layout",
			},
			returnErr: storagedriver.ErrSkipDir,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			drv := &fakeFlatStoreDriver{rootDir: rootDir, keys: tc.keys}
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
	}
}
