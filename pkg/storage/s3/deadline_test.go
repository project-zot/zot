package s3_test

import (
	"bytes"
	"context"
	"io"
	"path"
	"testing"
	"testing/synctest"
	"time"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/s3"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

func waitForStorageDeadline(t *testing.T, ctx context.Context) error {
	t.Helper()

	deadline, ok := ctx.Deadline()
	require.True(t, ok, "storage operation must have a deadline")
	require.Positive(t, time.Until(deadline))
	require.LessOrEqual(t, time.Until(deadline), 5*time.Minute)

	<-ctx.Done()

	return ctx.Err()
}

func TestSynchronousStorageDeadlines(t *testing.T) {
	operations := map[string]func(*s3.Driver) error{
		"stat": func(driver *s3.Driver) error {
			_, err := driver.Stat("/object")

			return err
		},
		"read file": func(driver *s3.Driver) error {
			_, err := driver.ReadFile("/object")

			return err
		},
		"write file": func(driver *s3.Driver) error {
			_, err := driver.WriteFile("/object", []byte("content"))

			return err
		},
		"multipart write file": func(driver *s3.Driver) error {
			_, err := driver.WriteFile("/object", make([]byte, multipartContentSize))

			return err
		},
		"list": func(driver *s3.Driver) error {
			_, err := driver.List("/objects")

			return err
		},
		"move": func(driver *s3.Driver) error { return driver.Move("/src", "/dst") },
		"link": func(driver *s3.Driver) error { return driver.Link("/src", "/dst") },
		"delete": func(driver *s3.Driver) error {
			return driver.Delete("/object")
		},
		"delete upload": func(driver *s3.Driver) error {
			return driver.Delete("/repo/.uploads/session")
		},
	}

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &mocks.StorageDriverMock{
					StatFn: func(ctx context.Context, _ string) (storagedriver.FileInfo, error) {
						return nil, waitForStorageDeadline(t, ctx)
					},
					GetContentFn: func(ctx context.Context, _ string) ([]byte, error) {
						return nil, waitForStorageDeadline(t, ctx)
					},
					PutContentFn: func(ctx context.Context, _ string, _ []byte) error {
						return waitForStorageDeadline(t, ctx)
					},
					WriterFn: func(ctx context.Context, _ string, _ bool) (storagedriver.FileWriter, error) {
						return &mocks.FileWriterMock{
							WriteFn: func(_ []byte) (int, error) {
								return 0, waitForStorageDeadline(t, ctx)
							},
						}, nil
					},
					ListFn: func(ctx context.Context, _ string) ([]string, error) {
						return nil, waitForStorageDeadline(t, ctx)
					},
					MoveFn: func(ctx context.Context, _, _ string) error {
						return waitForStorageDeadline(t, ctx)
					},
					DeleteFn: func(ctx context.Context, _ string) error {
						return waitForStorageDeadline(t, ctx)
					},
				}

				err := operation(s3.New(store))
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.ErrorIs(t, err, zerr.ErrStorageTransient)
				require.False(t, errclass.IsStorageObjectMissing(err))
			})
		})
	}
}

func TestStorageDeadlineCanceledAfterSuccess(t *testing.T) {
	var operationCtx context.Context

	driver := s3.New(&mocks.StorageDriverMock{
		MoveFn: func(ctx context.Context, _, _ string) error {
			operationCtx = ctx

			return nil
		},
	})

	require.NoError(t, driver.Move("/src", "/dst"))
	require.ErrorIs(t, operationCtx.Err(), context.Canceled)
}

func TestFinishBlobUploadDeadlineReleasesStoreLock(t *testing.T) {
	for _, stage := range []string{"layout stat", "index stat", "layout write", "index write", "move"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				content := []byte("hello world!")
				entered := make(chan struct{})
				storeDriver := &mocks.StorageDriverMock{
					ReaderFn: func(_ context.Context, _ string, _ int64) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(content)), nil
					},
				}
				storeDriver.StatFn = func(ctx context.Context, name string) (storagedriver.FileInfo, error) {
					layout := path.Base(name) == ispec.ImageLayoutFile
					index := path.Base(name) == ispec.ImageIndexFile

					if (stage == "layout stat" && layout) || (stage == "index stat" && index) {
						close(entered)

						return nil, waitForStorageDeadline(t, ctx)
					}

					if (stage == "layout write" && layout) || (stage == "index write" && index) {
						return nil, storagedriver.PathNotFoundError{Path: name}
					}

					return mocks.FileInfoFile(int64(len(content))), nil
				}
				storeDriver.PutContentFn = func(ctx context.Context, _ string, _ []byte) error {
					close(entered)

					return waitForStorageDeadline(t, ctx)
				}
				storeDriver.MoveFn = func(ctx context.Context, _, _ string) error {
					close(entered)

					return waitForStorageDeadline(t, ctx)
				}
				store := s3.NewImageStore("/store", "", false, false, log.NewTestLogger(),
					monitoring.NewNopMetricServer(), nil, storeDriver, nil, nil, nil)
				require.NotNil(t, store)

				finished := make(chan error, 1)
				go func() {
					finished <- store.FinishBlobUpload("repo", "session", nil, godigest.FromBytes(content))
				}()

				<-entered

				require.ErrorIs(t, <-finished, context.DeadlineExceeded)

				lockAcquired := false
				require.NoError(t, store.WithRepoReadLock("other-repo", func() error {
					lockAcquired = true

					return nil
				}))
				require.True(t, lockAcquired)
			})
		})
	}
}

func TestFinishBlobUploadStreamDeadlines(t *testing.T) {
	for _, stage := range []string{"writer", "commit", "close", "digest read"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				storeDriver := &mocks.StorageDriverMock{
					WriterFn: func(ctx context.Context, _ string, _ bool) (storagedriver.FileWriter, error) {
						if stage == "writer" {
							return nil, waitForStorageDeadline(t, ctx)
						}

						return &mocks.FileWriterMock{
							CommitFn: func() error {
								if stage == "commit" {
									return waitForStorageDeadline(t, ctx)
								}

								return nil
							},
							CloseFn: func() error {
								if stage == "close" {
									return waitForStorageDeadline(t, ctx)
								}

								return nil
							},
						}, nil
					},
					ReaderFn: func(ctx context.Context, _ string, _ int64) (io.ReadCloser, error) {
						return nil, waitForStorageDeadline(t, ctx)
					},
				}
				store := s3.NewImageStore("/store", "", false, false, log.NewTestLogger(),
					monitoring.NewNopMetricServer(), nil, storeDriver, nil, nil, nil)
				require.NotNil(t, store)
				require.ErrorIs(t, store.FinishBlobUpload("repo", "session", nil,
					godigest.FromString("hello world!")), context.DeadlineExceeded)
			})
		})
	}
}

func TestClientStorageStreamsHaveNoOperationDeadline(t *testing.T) {
	var readerCtx, writerCtx context.Context

	driver := s3.New(&mocks.StorageDriverMock{
		ReaderFn: func(ctx context.Context, _ string, _ int64) (io.ReadCloser, error) {
			readerCtx = ctx

			return io.NopCloser(bytes.NewReader(nil)), nil
		},
		WriterFn: func(ctx context.Context, _ string, _ bool) (storagedriver.FileWriter, error) {
			writerCtx = ctx

			return &mocks.FileWriterMock{}, nil
		},
	})
	reader, err := driver.Reader("/object", 0)
	require.NoError(t, err)
	writer, err := driver.Writer("/object", false)
	require.NoError(t, err)

	for _, ctx := range []context.Context{readerCtx, writerCtx} {
		_, hasDeadline := ctx.Deadline()
		require.False(t, hasDeadline)
		require.NoError(t, ctx.Err())
	}

	require.NoError(t, reader.Close())
	require.NoError(t, writer.Close())
}

func TestDedupeSnapshotDeadlines(t *testing.T) {
	for _, stage := range []string{"reader", "writer", "commit"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				content := []byte("hello world!")
				digest := godigest.FromBytes(content)
				storeDriver := &mocks.StorageDriverMock{
					StatFn: func(_ context.Context, name string) (storagedriver.FileInfo, error) {
						if name == "/store/origin" {
							return mocks.FileInfoFile(0), nil
						}

						return mocks.FileInfoFile(int64(len(content))), nil
					},
					ReaderFn: func(ctx context.Context, _ string, _ int64) (io.ReadCloser, error) {
						if stage == "reader" {
							return nil, waitForStorageDeadline(t, ctx)
						}

						return io.NopCloser(bytes.NewReader(content)), nil
					},
					WriterFn: func(ctx context.Context, _ string, _ bool) (storagedriver.FileWriter, error) {
						if stage == "writer" {
							return nil, waitForStorageDeadline(t, ctx)
						}

						return &mocks.FileWriterMock{
							WriteFn: func(content []byte) (int, error) { return len(content), nil },
							CommitFn: func() error {
								return waitForStorageDeadline(t, ctx)
							},
						}, nil
					},
				}
				cache := &mocks.CacheMock{
					GetBlobFn: func(_ godigest.Digest) (string, error) {
						return "/store/origin", nil
					},
				}
				store := s3.NewImageStore("/store", "", true, false, log.NewTestLogger(),
					monitoring.NewNopMetricServer(), nil, storeDriver, cache, nil, nil)
				require.NotNil(t, store)

				err := store.WithRepoLock("repo", func() error {
					return store.DedupeBlob("/store/repo/.uploads/session", digest, "repo", store.BlobPath("repo", digest))
				})
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.NoError(t, store.WithRepoReadLock("other-repo", func() error { return nil }))
			})
		})
	}
}
