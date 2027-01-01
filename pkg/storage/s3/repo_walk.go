package s3

import (
	"io"
	"path"
	"strings"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zreg "zotregistry.dev/zot/v2/pkg/regexp"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

var _ storageTypes.RepoWalker = (*Driver)(nil)

// repoDirFrame tracks an open ancestor directory during an S3 flat Walk.
//
// The S3 storage driver's Walk paginates ListObjectsV2 without a delimiter,
// returning keys in strict UTF-8 lexicographical order. An S3 repository is
// valid when its directory holds direct file objects named index.json and
// oci-layout (remote stores do not require a blobs/ directory).
//
// Because inferred directories may be synthesized from noncanonical keys, the
// walker ignores directory callbacks and noncanonical paths, deriving ancestor
// frames solely from canonical file keys. Because nested repositories whose
// names sort before "oci-layout" (such as "a/b" inside "a") appear before
// "a/index.json" and "a/oci-layout", their emissions are held in the nearest
// unresolved ancestor's pending slice until that ancestor resolves. That
// preserves ValidateRepo order on canonical layouts, filters out anything under
// "<repo>/blobs" once the parent resolves as a repository, and resolves
// non-repo namespaces as soon as any direct child prefix sorts past
// "oci-layout" so pending children flush without waiting for EOF.
type repoDirFrame struct {
	rel       string
	hasIndex  bool
	hasLayout bool
	resolved  bool
	pending   []string
}

type repoWalker struct {
	rootDir string
	emit    func(repo string) error
	stack   []repoDirFrame
}

// WalkRepos discovers valid OCI repositories under rootDir in a single flat
// Walk pass and invokes emit for each repository in parent-before-child order.
// Returning a non-nil error from emit stops the walk and returns that error.
func (driver *Driver) WalkRepos(rootDir string, emit func(repo string) error) error {
	return WalkRepos(rootDir, driver.Walk, emit)
}

// WalkRepos runs the single-pass S3 repository discovery algorithm over walk.
// It is exported so test wrappers (such as storageerrclass.HookDriver) can
// intercept Walk while exercising the same discovery logic.
func WalkRepos(
	rootDir string,
	walk func(path string, f storagedriver.WalkFn) error,
	emit func(repo string) error,
) error {
	var emitErr error

	walker := repoWalker{
		rootDir: rootDir,
		emit: func(repo string) error {
			emitErr = emit(repo)
			if emitErr != nil {
				return io.EOF
			}

			return nil
		},
	}

	err := walk(rootDir, walker.visit)
	if err == nil {
		err = walker.finish()
	}

	if emitErr != nil {
		return emitErr
	}

	return err
}

// relPath returns target relative to rootDir using POSIX slash semantics only.
// S3 keys preserve literal backslashes, so OS filepath helpers would treat them
// as directory separators on Windows.
func relPath(rootDir, target string) (string, bool) {
	if path.Clean(target) != target {
		return "", false
	}

	root := path.Clean(rootDir)

	var rel string

	switch root {
	case "/":
		if !strings.HasPrefix(target, "/") {
			return "", false
		}

		rel = strings.TrimPrefix(target, "/")
	case ".":
		if strings.HasPrefix(target, "/") {
			return "", false
		}

		rel = target
	default:
		prefix := root + "/"
		if !strings.HasPrefix(target, prefix) {
			return "", false
		}

		rel = strings.TrimPrefix(target, prefix)
	}

	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}

	return rel, true
}

func (w *repoWalker) visit(fileInfo storagedriver.FileInfo) error {
	// Inferred directories may come from noncanonical object keys.
	if fileInfo.IsDir() {
		return nil
	}

	rel, ok := relPath(w.rootDir, fileInfo.Path())
	if !ok {
		return nil
	}

	parentRel := path.Dir(rel)
	if parentRel == "." {
		return w.popUntil("")
	}

	if !zreg.FullNameRegexp.MatchString(parentRel) {
		return nil
	}

	if err := w.popUntil(parentRel); err != nil {
		return err
	}

	parts := strings.Split(parentRel, "/")
	for i := range parts {
		dirRel := strings.Join(parts[:i+1], "/")
		if i < len(w.stack) && w.stack[i].rel == dirRel {
			continue
		}

		if err := w.onDir(dirRel); err != nil {
			return err
		}
	}

	return w.onFile(rel)
}

func (w *repoWalker) onDir(rel string) error {
	base := path.Base(rel)

	if len(w.stack) > 0 {
		topIdx := len(w.stack) - 1
		// Directory prefixes carry a trailing "/" in S3 keys, so compare
		// base+"/" rather than base: subtrees like "oci/" and "oci-layout/"
		// sort after the direct "oci-layout" object ('/' > '-').
		if !w.stack[topIdx].resolved && base+"/" > ispec.ImageLayoutFile {
			if err := w.resolveNonRepo(topIdx); err != nil {
				return err
			}
		}
	}

	w.stack = append(w.stack, repoDirFrame{rel: rel})

	return nil
}

func (w *repoWalker) onFile(rel string) error {
	topIdx := len(w.stack) - 1
	top := &w.stack[topIdx]
	base := path.Base(rel)

	switch base {
	case ispec.ImageIndexFile:
		top.hasIndex = true
	case ispec.ImageLayoutFile:
		top.hasLayout = true
	}

	if !top.resolved && top.hasIndex && top.hasLayout {
		return w.resolveRepo(topIdx)
	}

	if !top.resolved && base > ispec.ImageLayoutFile {
		return w.resolveNonRepo(topIdx)
	}

	return nil
}

func (w *repoWalker) finish() error {
	return w.popUntil("")
}

func (w *repoWalker) popUntil(parentRel string) error {
	for len(w.stack) > 0 {
		topIdx := len(w.stack) - 1
		topRel := w.stack[topIdx].rel

		if parentRel != "" && parentRel != "." &&
			(topRel == parentRel || strings.HasPrefix(parentRel, topRel+"/")) {
			break
		}

		if !w.stack[topIdx].resolved {
			if err := w.resolveNonRepo(topIdx); err != nil {
				return err
			}
		}

		w.stack = w.stack[:topIdx]
	}

	return nil
}

func (w *repoWalker) nearestUnresolvedAncestor(idx int) *repoDirFrame {
	for ancestorIdx := idx - 1; ancestorIdx >= 0; ancestorIdx-- {
		if !w.stack[ancestorIdx].resolved {
			return &w.stack[ancestorIdx]
		}
	}

	return nil
}

func (w *repoWalker) resolveRepo(idx int) error {
	frame := &w.stack[idx]
	frame.resolved = true

	blobsPath := frame.rel + "/" + ispec.ImageBlobsDir
	blobsPrefix := blobsPath + "/"

	pending := frame.pending
	frame.pending = nil

	filtered := pending[:0]
	for _, entry := range pending {
		if entry == blobsPath || strings.HasPrefix(entry, blobsPrefix) {
			continue
		}

		filtered = append(filtered, entry)
	}

	if ancestor := w.nearestUnresolvedAncestor(idx); ancestor != nil {
		ancestor.pending = append(ancestor.pending, frame.rel)
		ancestor.pending = append(ancestor.pending, filtered...)

		return nil
	}

	if err := w.emit(frame.rel); err != nil {
		return err
	}

	for _, entry := range filtered {
		if err := w.emit(entry); err != nil {
			return err
		}
	}

	return nil
}

func (w *repoWalker) resolveNonRepo(idx int) error {
	frame := &w.stack[idx]
	frame.resolved = true

	pending := frame.pending
	frame.pending = nil

	if len(pending) == 0 {
		return nil
	}

	if ancestor := w.nearestUnresolvedAncestor(idx); ancestor != nil {
		ancestor.pending = append(ancestor.pending, pending...)

		return nil
	}

	for _, entry := range pending {
		if err := w.emit(entry); err != nil {
			return err
		}
	}

	return nil
}
