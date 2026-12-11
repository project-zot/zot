package imagestore

import (
	"path"
	"strings"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zreg "zotregistry.dev/zot/v2/pkg/regexp"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// s3DirFrame tracks an open ancestor directory during an S3 flat Walk.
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
// preserves ValidateRepo order on canonical layouts, filters out
// anything under "<repo>/blobs" once the parent resolves as a repository, and
// resolves non-repo namespaces as soon as any direct child sorts past
// "oci-layout" to bound buffered names.
type s3DirFrame struct {
	rel       string
	hasIndex  bool
	hasLayout bool
	resolved  bool
	pending   []string
}

type s3RepoWalker struct {
	rootDir string
	emit    func(repo string)
	stack   []s3DirFrame
}

func (is *ImageStore) useS3RepoWalk() bool {
	return is.storeDriver.Name() == storageConstants.S3StorageDriverName
}

func (is *ImageStore) walkS3Repos(emit func(repo string)) error {
	walker := s3RepoWalker{
		rootDir: is.rootDir,
		emit:    emit,
	}

	err := is.storeDriver.Walk(is.rootDir, walker.visit)
	if err == nil {
		walker.finish()
	}

	return err
}

// s3RelPath returns target relative to rootDir using POSIX slash semantics
// only. S3 keys preserve literal backslashes, so OS filepath helpers would
// treat them as directory separators on Windows.
func s3RelPath(rootDir, target string) (string, bool) {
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

func (w *s3RepoWalker) visit(fileInfo driver.FileInfo) error {
	// Inferred directories may come from noncanonical object keys.
	if fileInfo.IsDir() {
		return nil
	}

	rel, ok := s3RelPath(w.rootDir, fileInfo.Path())
	if !ok {
		return nil
	}

	parentRel := path.Dir(rel)
	if parentRel == "." {
		w.popUntil("")

		return nil
	}

	if !zreg.FullNameRegexp.MatchString(parentRel) {
		return nil
	}

	w.popUntil(parentRel)

	parts := strings.Split(parentRel, "/")
	for i := range parts {
		dirRel := strings.Join(parts[:i+1], "/")
		if i < len(w.stack) && w.stack[i].rel == dirRel {
			continue
		}

		w.onDir(dirRel)
	}

	w.onFile(rel)

	return nil
}

func (w *s3RepoWalker) onDir(rel string) {
	base := path.Base(rel)

	if len(w.stack) > 0 {
		topIdx := len(w.stack) - 1
		if !w.stack[topIdx].resolved && base > ispec.ImageLayoutFile {
			w.resolveNonRepo(topIdx)
		}
	}

	w.stack = append(w.stack, s3DirFrame{rel: rel})
}

func (w *s3RepoWalker) onFile(rel string) {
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
		w.resolveRepo(topIdx)

		return
	}

	if !top.resolved && base > ispec.ImageLayoutFile {
		w.resolveNonRepo(topIdx)
	}
}

func (w *s3RepoWalker) finish() {
	w.popUntil("")
}

func (w *s3RepoWalker) popUntil(parentRel string) {
	for len(w.stack) > 0 {
		topIdx := len(w.stack) - 1
		topRel := w.stack[topIdx].rel

		if parentRel != "" && parentRel != "." &&
			(topRel == parentRel || strings.HasPrefix(parentRel, topRel+"/")) {
			break
		}

		if !w.stack[topIdx].resolved {
			w.resolveNonRepo(topIdx)
		}

		w.stack = w.stack[:topIdx]
	}
}

func (w *s3RepoWalker) nearestUnresolvedAncestor(idx int) *s3DirFrame {
	for k := idx - 1; k >= 0; k-- {
		if !w.stack[k].resolved {
			return &w.stack[k]
		}
	}

	return nil
}

func (w *s3RepoWalker) resolveRepo(idx int) {
	frame := &w.stack[idx]
	frame.resolved = true

	blobsPath := frame.rel + "/" + ispec.ImageBlobsDir
	blobsPrefix := blobsPath + "/"

	pending := frame.pending
	frame.pending = nil

	filtered := pending[:0]
	for _, p := range pending {
		if p == blobsPath || strings.HasPrefix(p, blobsPrefix) {
			continue
		}

		filtered = append(filtered, p)
	}

	if ancestor := w.nearestUnresolvedAncestor(idx); ancestor != nil {
		ancestor.pending = append(ancestor.pending, frame.rel)
		ancestor.pending = append(ancestor.pending, filtered...)

		return
	}

	w.emit(frame.rel)

	for _, p := range filtered {
		w.emit(p)
	}
}

func (w *s3RepoWalker) resolveNonRepo(idx int) {
	frame := &w.stack[idx]
	frame.resolved = true

	pending := frame.pending
	frame.pending = nil

	if len(pending) == 0 {
		return
	}

	if ancestor := w.nearestUnresolvedAncestor(idx); ancestor != nil {
		ancestor.pending = append(ancestor.pending, pending...)

		return
	}

	for _, p := range pending {
		w.emit(p)
	}
}
