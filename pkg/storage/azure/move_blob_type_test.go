package azure_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/storage/azure"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// TestMoveOntoOtherBlobType covers Azure refusing to copy over an existing destination of another
// blob type, as when content staged as an AppendBlob is moved onto a BlockBlob placeholder: a
// zero-length destination is deleted and the move retried, one with content is never deleted.
func TestMoveOntoOtherBlobType(t *testing.T) {
	invalidBlobType := &azcore.ResponseError{
		ErrorCode:  string(bloberror.InvalidBlobType),
		StatusCode: http.StatusConflict,
	}

	const (
		src = "/repo/.uploads/staged"
		dst = "/repo/blobs/sha256/placeholder"
	)

	// newStore returns a store whose destination is destSize bytes long until it is deleted, and
	// which refuses a move onto it while it exists.
	newStore := func(destSize int64) (*mocks.StorageDriverMock, *[]string) {
		calls := []string{}
		destExists := true

		store := &mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				calls = append(calls, "move")

				if destExists {
					return invalidBlobType
				}

				return nil
			},
			StatFn: func(ctx context.Context, path string) (storagedriver.FileInfo, error) {
				calls = append(calls, "stat")

				if !destExists {
					return nil, storagedriver.PathNotFoundError{Path: path, DriverName: "azure"}
				}

				return mocks.FileInfoFile(destSize), nil
			},
			DeleteFn: func(ctx context.Context, path string) error {
				calls = append(calls, "delete "+path)
				destExists = false

				return nil
			},
		}

		return store, &calls
	}

	Convey("A placeholder of another blob type is replaced", t, func() {
		store, calls := newStore(0)

		So(azure.New(store).Move(src, dst), ShouldBeNil)
		// the last stat checks that the move took the source
		So(*calls, ShouldResemble, []string{"move", "stat", "delete " + dst, "move", "stat"})
	})

	Convey("A retried move that fails puts the placeholder back", t, func() {
		store, calls := newStore(0)
		retryErr := &azcore.ResponseError{ErrorCode: string(bloberror.ServerBusy), StatusCode: http.StatusServiceUnavailable}

		moves := 0
		store.MoveFn = func(ctx context.Context, sourcePath, destPath string) error {
			moves++

			*calls = append(*calls, "move")

			if moves == 1 {
				return invalidBlobType
			}

			return retryErr
		}

		var recreated []byte

		store.PutContentFn = func(ctx context.Context, path string, content []byte) error {
			*calls = append(*calls, "put "+path)
			recreated = content

			return nil
		}

		So(azure.New(store).Move(src, dst), ShouldNotBeNil)
		So(*calls, ShouldResemble, []string{"move", "stat", "delete " + dst, "move", "stat", "put " + dst})
		So(recreated, ShouldBeEmpty)
	})

	Convey("A retried move that fails after the copy completed keeps the destination", t, func() {
		store, calls := newStore(0)
		destSize := int64(0)

		moves := 0
		store.MoveFn = func(ctx context.Context, sourcePath, destPath string) error {
			moves++

			*calls = append(*calls, "move")

			if moves == 1 {
				return invalidBlobType
			}

			// copied, then failing to delete the source
			destSize = 42

			return &azcore.ResponseError{ErrorCode: string(bloberror.ServerBusy), StatusCode: http.StatusServiceUnavailable}
		}

		statDeleted := false
		store.DeleteFn = func(ctx context.Context, path string) error {
			*calls = append(*calls, "delete "+path)
			statDeleted = true

			return nil
		}
		store.StatFn = func(ctx context.Context, path string) (storagedriver.FileInfo, error) {
			*calls = append(*calls, "stat")

			if statDeleted && destSize == 0 {
				return nil, storagedriver.PathNotFoundError{Path: path, DriverName: "azure"}
			}

			return mocks.FileInfoFile(destSize), nil
		}
		store.PutContentFn = func(ctx context.Context, path string, content []byte) error {
			*calls = append(*calls, "put "+path)

			return nil
		}

		So(azure.New(store).Move(src, dst), ShouldNotBeNil)
		So(*calls, ShouldResemble, []string{"move", "stat", "delete " + dst, "move", "stat"})
	})

	Convey("A destination with content of another blob type is kept, and the move fails", t, func() {
		store, calls := newStore(42)

		So(azure.New(store).Move(src, dst), ShouldNotBeNil)
		So(*calls, ShouldResemble, []string{"move", "stat"})
	})

	Convey("A move that returns with its copy aborted fails", t, func() {
		calls := []string{}
		store := &mocks.StorageDriverMock{
			// maxretries -1: the pending copy is aborted, and the move returns no error
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				calls = append(calls, "move")

				return nil
			},
			StatFn: func(ctx context.Context, path string) (storagedriver.FileInfo, error) {
				calls = append(calls, "stat "+path)

				return mocks.FileInfoFile(42), nil
			},
		}

		So(azure.New(store).Move(src, dst), ShouldNotBeNil)
		So(calls, ShouldResemble, []string{"move", "stat " + src})
	})

	Convey("A move whose source is gone after it succeeds", t, func() {
		store := &mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error { return nil },
			StatFn: func(ctx context.Context, path string) (storagedriver.FileInfo, error) {
				return nil, storagedriver.PathNotFoundError{Path: path, DriverName: "azure"}
			},
		}

		So(azure.New(store).Move(src, dst), ShouldBeNil)
	})

	Convey("Other move errors are returned without touching the destination", t, func() {
		calls := []string{}
		store := &mocks.StorageDriverMock{
			MoveFn: func(ctx context.Context, sourcePath, destPath string) error {
				calls = append(calls, "move")

				return &azcore.ResponseError{ErrorCode: string(bloberror.ServerBusy), StatusCode: http.StatusServiceUnavailable}
			},
		}

		So(azure.New(store).Move(src, dst), ShouldNotBeNil)
		So(calls, ShouldResemble, []string{"move"})
	})
}
