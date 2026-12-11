package imagestore

import (
	"path"
	"strings"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zreg "zotregistry.dev/zot/v2/pkg/regexp"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// s3CatalogDirFrame tracks an open ancestor directory during an S3 flat Walk.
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
// non-repo namespaces as soon as any direct child sorts past "oci-layout" so
// pending children flush without waiting for EOF.
//
// GetNextRepositories uses this walker only for unbounded S3 calls
// (maxEntries < 0): bounded calls keep ValidateRepo so a small page under an
// unresolved namespace still stops early without scanning the whole namespace.
type s3CatalogDirFrame struct {
	rel       string
	hasIndex  bool
	hasLayout bool
	resolved  bool
	pending   []string
}

type s3CatalogWalker struct {
	rootDir string
	emit    func(repo string) error
	stack   []s3CatalogDirFrame
}

func (is *ImageStore) useS3CatalogWalk() bool {
	return is.storeDriver.Name() == storageConstants.S3StorageDriverName
}

func (is *ImageStore) walkS3Catalog(emit func(repo string) error) error {
	walker := s3CatalogWalker{
		rootDir: is.rootDir,
		emit:    emit,
	}

	err := is.storeDriver.Walk(is.rootDir, walker.visit)
	if err == nil {
		err = walker.finish()
	}

	return err
}

// s3CatalogRelPath returns target relative to rootDir using POSIX slash
// semantics only. S3 keys preserve literal backslashes, so OS filepath helpers
// would treat them as directory separators on Windows.
func s3CatalogRelPath(rootDir, target string) (string, bool) {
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

func (w *s3CatalogWalker) visit(fileInfo driver.FileInfo) error {
	// Inferred directories may come from noncanonical object keys.
	if fileInfo.IsDir() {
		return nil
	}

	rel, ok := s3CatalogRelPath(w.rootDir, fileInfo.Path())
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

func (w *s3CatalogWalker) onDir(rel string) error {
	base := path.Base(rel)

	if len(w.stack) > 0 {
		topIdx := len(w.stack) - 1
		if !w.stack[topIdx].resolved && base > ispec.ImageLayoutFile {
			if err := w.resolveNonRepo(topIdx); err != nil {
				return err
			}
		}
	}

	w.stack = append(w.stack, s3CatalogDirFrame{rel: rel})

	return nil
}

func (w *s3CatalogWalker) onFile(rel string) error {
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

func (w *s3CatalogWalker) finish() error {
	return w.popUntil("")
}

func (w *s3CatalogWalker) popUntil(parentRel string) error {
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

func (w *s3CatalogWalker) nearestUnresolvedAncestor(idx int) *s3CatalogDirFrame {
	for ancestorIdx := idx - 1; ancestorIdx >= 0; ancestorIdx-- {
		if !w.stack[ancestorIdx].resolved {
			return &w.stack[ancestorIdx]
		}
	}

	return nil
}

func (w *s3CatalogWalker) resolveRepo(idx int) error {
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

func (w *s3CatalogWalker) resolveNonRepo(idx int) error {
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
