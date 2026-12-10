package sftp

import (
	"context"
	"io"
	"net/http"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// Adapter exposes a distribution StorageDriver through zot's narrower Driver
// interface. It mirrors pkg/storage/s3/driver.go by design: each backend keeps
// its own adapter so backend-specific semantics stay local.
type Adapter struct {
	store storagedriver.StorageDriver
}

// asserts Adapter implements zot's storage driver interface, so a missing
// method fails to compile here rather than at the storage wiring call site.
var _ storageTypes.Driver = (*Adapter)(nil)

func New(storeDriver storagedriver.StorageDriver) *Adapter {
	return &Adapter{store: storeDriver}
}

func (a *Adapter) Name() string {
	return storageConstants.SFTPStorageDriverName
}

// EnsureDir is a no-op: every Writer call creates its parent directories, so
// there is no path that needs a directory materialized ahead of its first
// write. Creating empty directories eagerly would also leave repo directories
// that fail ValidateRepo behind on the remote host.
func (a *Adapter) EnsureDir(path string) error {
	return nil
}

// ListSubDirs returns no directories, matching the s3 adapter, so startup
// namespace pruning skips sftp stores.
// ponytail: empty namespace dirs stay on the remote; implement with a
// non-recursive rmdir on *Driver if that matters.
func (a *Adapter) ListSubDirs(string) ([]string, error) {
	return nil, nil
}

// RemoveEmptyDir is a no-op: the wrapped driver's Delete is recursive, so it
// cannot safely remove only an empty directory.
func (a *Adapter) RemoveEmptyDir(string) error {
	return nil
}

func (a *Adapter) DirExists(path string) bool {
	info, err := a.store.Stat(context.Background(), path)

	return err == nil && info.IsDir()
}

func (a *Adapter) Reader(path string, offset int64) (io.ReadCloser, error) {
	return a.store.Reader(context.Background(), path, offset)
}

func (a *Adapter) ReadFile(path string) ([]byte, error) {
	return a.store.GetContent(context.Background(), path)
}

func (a *Adapter) Delete(path string) error {
	return a.store.Delete(context.Background(), path)
}

func (a *Adapter) Stat(path string) (storagedriver.FileInfo, error) {
	return a.store.Stat(context.Background(), path)
}

func (a *Adapter) Writer(filepath string, append bool) (storagedriver.FileWriter, error) { //nolint:predeclared
	return a.store.Writer(context.Background(), filepath, append)
}

func (a *Adapter) WriteFile(filepath string, content []byte) (int, error) {
	if err := a.store.PutContent(context.Background(), filepath, content); err != nil {
		return -1, err
	}

	return len(content), nil
}

func (a *Adapter) Walk(path string, walkFn storagedriver.WalkFn) error {
	return a.store.Walk(context.Background(), path, walkFn)
}

func (a *Adapter) List(fullpath string) ([]string, error) {
	return a.store.List(context.Background(), fullpath)
}

func (a *Adapter) Move(sourcePath, destPath string) error {
	return a.store.Move(context.Background(), sourcePath, destPath)
}

func (a *Adapter) SameFile(path1, path2 string) bool {
	info1, err1 := a.store.Stat(context.Background(), path1)
	info2, err2 := a.store.Stat(context.Background(), path2)

	if err1 != nil || err2 != nil {
		return false
	}

	return info1.IsDir() == info2.IsDir() &&
		info1.ModTime() == info2.ModTime() &&
		info1.Path() == info2.Path() &&
		info1.Size() == info2.Size()
}

// Link writes an empty placeholder, the dedupe convention imagestore uses for
// every non-local driver: a zero-length blob resolves to its original via the
// cache. A real SSH hardlink would break that convention.
func (a *Adapter) Link(src, dest string) error {
	// PutContent ignores src; writing an empty object onto the origin would destroy content.
	if src == dest {
		return nil
	}

	return a.store.PutContent(context.Background(), dest, []byte{})
}

func (a *Adapter) RedirectURL(r *http.Request, path string) (string, error) {
	return a.store.RedirectURL(r, path)
}
