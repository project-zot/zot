package sftp

import (
	"context"
	"io"
	"os"
	"path"
	"strings"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	gosftp "github.com/pkg/sftp"

	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
)

// Driver is a distribution storage driver backed by a remote SFTP host.
type Driver struct {
	pool          *pool
	rootDirectory string
}

func newDriver(cfg Config, rootDirectory string) (*Driver, error) {
	connPool, err := newPool(cfg)
	if err != nil {
		return nil, err
	}

	return &Driver{pool: connPool, rootDirectory: path.Clean(rootDirectory)}, nil
}

func (d *Driver) Name() string {
	return storageConstants.SFTPStorageDriverName
}

// fullPath prefixes a registry-relative path with the configured root, the
// same way the GCS and Azure drivers do.
func (d *Driver) fullPath(subPath string) string {
	return path.Join(d.rootDirectory, subPath)
}

func (d *Driver) GetContent(ctx context.Context, subPath string) ([]byte, error) {
	reader, err := d.Reader(ctx, subPath, 0)
	if err != nil {
		return nil, err
	}

	defer reader.Close()

	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	return content, nil
}

// readCloser holds a pooled connection for the life of a stream. Close
// releases the connection back to the pool exactly once, using the error
// from the underlying close rather than anything observed from Read: an
// ordinary end-of-stream io.EOF from Read must never reach release, which
// treats io.EOF as proof the transport died.
type readCloser struct {
	io.ReadCloser

	pool   *pool
	pooled *conn
	closed bool
}

func (rc *readCloser) Close() error {
	if rc.closed {
		return nil
	}

	rc.closed = true

	err := rc.ReadCloser.Close()

	rc.pool.release(rc.pooled, err)

	return err
}

func (d *Driver) Reader(ctx context.Context, subPath string, offset int64) (io.ReadCloser, error) {
	if offset < 0 {
		return nil, storagedriver.InvalidOffsetError{
			Path:       subPath,
			Offset:     offset,
			DriverName: storageConstants.SFTPStorageDriverName,
		}
	}

	pooled, err := d.pool.acquire(ctx)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	file, err := pooled.sftpClient.Open(d.fullPath(subPath))
	if err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			_ = file.Close()
			d.pool.release(pooled, err)

			return nil, mapError(subPath, err)
		}
	}

	return &readCloser{ReadCloser: file, pool: d.pool, pooled: pooled}, nil
}

// fileInfo adapts os.FileInfo to storagedriver.FileInfo, which additionally
// exposes the registry-relative path.
type fileInfo struct {
	os.FileInfo

	path string
}

func (fi fileInfo) Path() string { return fi.path }

func (fi fileInfo) Size() int64 {
	if fi.IsDir() {
		return 0
	}

	return fi.FileInfo.Size()
}

func (d *Driver) Stat(ctx context.Context, subPath string) (storagedriver.FileInfo, error) {
	var info os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		stat, statErr := client.Stat(d.fullPath(subPath))
		if statErr != nil {
			return statErr
		}

		info = stat

		return nil
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	return fileInfo{FileInfo: info, path: subPath}, nil
}

// relativePath converts an absolute remote path back to the registry-relative
// form the distribution contract expects.
func (d *Driver) relativePath(absolute string) string {
	trimmed := strings.TrimPrefix(absolute, d.rootDirectory)
	if trimmed == "" {
		return "/"
	}

	if !strings.HasPrefix(trimmed, "/") {
		return "/" + trimmed
	}

	return trimmed
}

func (d *Driver) List(ctx context.Context, subPath string) ([]string, error) {
	var entries []os.FileInfo

	err := d.pool.withClient(ctx, func(client *gosftp.Client) error {
		listed, readErr := client.ReadDir(d.fullPath(subPath))
		if readErr != nil {
			return readErr
		}

		entries = listed

		return nil
	})
	if err != nil {
		return nil, mapError(subPath, err)
	}

	children := make([]string, 0, len(entries))
	for _, entry := range entries {
		children = append(children, d.relativePath(path.Join(d.fullPath(subPath), entry.Name())))
	}

	return children, nil
}

func (d *Driver) PutContent(ctx context.Context, subPath string, content []byte) error {
	writer, err := d.Writer(ctx, subPath, false)
	if err != nil {
		return err
	}

	if _, err := writer.Write(content); err != nil {
		_ = writer.Cancel(ctx)

		return mapError(subPath, err)
	}

	if err := writer.Commit(ctx); err != nil {
		_ = writer.Cancel(ctx)

		return err
	}

	return writer.Close()
}

func (d *Driver) Writer(ctx context.Context, subPath string, isAppend bool) (storagedriver.FileWriter, error) {
	fullPath := d.fullPath(subPath)

	pooled, err := d.pool.acquire(ctx)
	if err != nil {
		return nil, mapError(subPath, err)
	}

	// SFTP creates no intermediate directories, unlike the object stores the
	// other remote drivers target.
	if err := pooled.sftpClient.MkdirAll(path.Dir(fullPath)); err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	flags := os.O_WRONLY | os.O_CREATE
	if !isAppend {
		flags |= os.O_TRUNC
	}

	file, err := pooled.sftpClient.OpenFile(fullPath, flags)
	if err != nil {
		d.pool.release(pooled, err)

		return nil, mapError(subPath, err)
	}

	var offset int64

	if isAppend {
		end, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			_ = file.Close()
			d.pool.release(pooled, err)

			return nil, mapError(subPath, err)
		}

		offset = end
	}

	return newFileWriter(file, d.pool, pooled, fullPath, subPath, isAppend, offset), nil
}
