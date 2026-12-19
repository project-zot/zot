package sftp

import (
	"context"
	"errors"
	"os"
	"path"
	"strconv"
	"sync"
	"testing"

	storagedriver "github.com/distribution/distribution/v3/registry/storage/driver"
	. "github.com/smartystreets/goconvey/convey"
)

func TestDriverMutate(t *testing.T) {
	Convey("driver mutating operations", t, func() {
		driver, rootDir := newTestDriver(t)
		ctx := context.Background()

		Convey("Move onto an existing destination replaces it", func() {
			So(driver.PutContent(ctx, "/src", []byte("new")), ShouldBeNil)
			So(driver.PutContent(ctx, "/dst", []byte("old")), ShouldBeNil)

			So(driver.Move(ctx, "/src", "/dst"), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/dst")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "new")

			_, err = driver.GetContent(ctx, "/src")
			So(err, ShouldNotBeNil)
		})

		Convey("Move falls back when posix-rename is unavailable", func() {
			So(driver.PutContent(ctx, "/fsrc", []byte("new")), ShouldBeNil)
			So(driver.PutContent(ctx, "/fdst", []byte("old")), ShouldBeNil)

			So(driver.moveFallback(ctx, "/fsrc", "/fdst"), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/fdst")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "new")

			entries, err := os.ReadDir(rootDir)
			So(err, ShouldBeNil)

			for _, entry := range entries {
				So(entry.Name(), ShouldNotContainSubstring, ".replaced-")
			}
		})

		Convey("moveFallback ignores a missing destination", func() {
			So(driver.PutContent(ctx, "/fsrc2", []byte("new")), ShouldBeNil)

			So(driver.moveFallback(ctx, "/fsrc2", "/never-existed"), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/never-existed")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "new")
		})

		Convey("moveFallback propagates a real failure removing the destination instead of swallowing it", func() {
			So(driver.PutContent(ctx, "/fsrc3", []byte("new")), ShouldBeNil)
			So(driver.PutContent(ctx, "/populated/child", []byte("c")), ShouldBeNil)

			// /populated is a non-empty directory: removing it fails with
			// ENOTEMPTY, not a not-exist error. A non-nil return alone
			// doesn't distinguish "propagated the removal failure" from
			// "swallowed it and failed later in Rename instead" — renaming
			// onto a directory that is still there fails either way. What
			// does distinguish them: Client.Remove wraps its failure in
			// *os.PathError{Op: "remove"}; Client.Rename's failure is a bare
			// *sftp.StatusError with no such wrapping. Seeing the PathError
			// here proves the error came from the Remove call itself, and
			// that Rename was never reached.
			err := driver.moveFallback(ctx, "/fsrc3", "/populated")
			So(err, ShouldNotBeNil)

			var pathErr *os.PathError
			So(errors.As(err, &pathErr), ShouldBeTrue)
			So(pathErr.Op, ShouldEqual, "remove")

			content, getErr := driver.GetContent(ctx, "/populated/child")
			So(getErr, ShouldBeNil)
			So(string(content), ShouldEqual, "c")
		})

		Convey("Move creates destination parents", func() {
			So(driver.PutContent(ctx, "/orphan", []byte("x")), ShouldBeNil)
			So(driver.Move(ctx, "/orphan", "/a/b/c/adopted"), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/a/b/c/adopted")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "x")
		})

		Convey("Move dispatches on hasExtension rather than always taking one branch", func() {
			// An empty directory as the destination distinguishes the two
			// branches on this fixture: both PosixRename and plain Rename
			// resolve to os.Rename server-side here, and os.Rename(file,
			// emptyDir) fails with EISDIR regardless of which SFTP op
			// triggered it. moveFallback removes the empty destination
			// directory first, so its Rename lands on a bare path and
			// succeeds. Forcing hasExtension false or true (driver.pool is
			// this same white-box package's own type) exercises Move's
			// actual dispatch, not moveFallback called directly.
			driver.pool.mutex.Lock()
			driver.pool.extensions[posixRenameExtension] = false
			driver.pool.mutex.Unlock()

			So(driver.PutContent(ctx, "/psrc", []byte("new")), ShouldBeNil)
			So(os.Mkdir(path.Join(rootDir, "pdst"), 0o755), ShouldBeNil)
			So(driver.Move(ctx, "/psrc", "/pdst"), ShouldBeNil)

			driver.pool.mutex.Lock()
			driver.pool.extensions[posixRenameExtension] = true
			driver.pool.mutex.Unlock()

			So(driver.PutContent(ctx, "/psrc2", []byte("new")), ShouldBeNil)
			So(os.Mkdir(path.Join(rootDir, "pdst2"), 0o755), ShouldBeNil)
			So(driver.Move(ctx, "/psrc2", "/pdst2"), ShouldNotBeNil)
		})

		Convey("Delete removes a subtree", func() {
			So(driver.PutContent(ctx, "/tree/one", []byte("1")), ShouldBeNil)
			So(driver.PutContent(ctx, "/tree/nested/two", []byte("2")), ShouldBeNil)

			So(driver.Delete(ctx, "/tree"), ShouldBeNil)

			_, err := os.Stat(path.Join(rootDir, "tree"))
			So(os.IsNotExist(err), ShouldBeTrue)
		})

		Convey("Delete of a missing path is PathNotFoundError", func() {
			err := driver.Delete(ctx, "/absent")

			var notFound storagedriver.PathNotFoundError
			So(errors.As(err, &notFound), ShouldBeTrue)
		})

		Convey("Delete does not report success while a concurrent race leaves part of the subtree", func() {
			// RemoveAll aborts at its first error. A background deletion of
			// "/racytree/racer" racing the main Delete("/racytree") call can
			// make RemoveAll's own recursion into "racer" fail not-exist
			// before it reaches the "keep*" siblings — the exact partial-
			// removal scenario the retry-after-Stat check in Delete exists
			// for. Whether or not this particular run's timing actually
			// lands the race, the outcome must hold either way: the whole
			// subtree gone, and a nil error only once it really is.
			base := "/racytree"
			for i := range 40 {
				keepPath := base + "/keep" + strconv.Itoa(i)
				So(driver.PutContent(ctx, keepPath, []byte("k")), ShouldBeNil)
			}

			So(driver.PutContent(ctx, base+"/racer/x", []byte("r")), ShouldBeNil)

			var wg sync.WaitGroup

			wg.Go(func() {
				_ = driver.Delete(ctx, base+"/racer")
			})

			err := driver.Delete(ctx, base)
			wg.Wait()

			So(err, ShouldBeNil)

			_, statErr := os.Stat(path.Join(rootDir, "racytree"))
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})

		Convey("Walk visits every entry without per-child Stat", func() {
			So(driver.PutContent(ctx, "/walk/one", []byte("1")), ShouldBeNil)
			So(driver.PutContent(ctx, "/walk/nested/two", []byte("2")), ShouldBeNil)

			visited := []string{}

			err := driver.Walk(ctx, "/walk", func(info storagedriver.FileInfo) error {
				visited = append(visited, info.Path())

				return nil
			})
			So(err, ShouldBeNil)
			So(visited, ShouldContain, "/walk/one")
			So(visited, ShouldContain, "/walk/nested")
			So(visited, ShouldContain, "/walk/nested/two")
		})

		Convey("Walk does not descend past ErrSkipDir on a directory, but visits its siblings", func() {
			So(driver.PutContent(ctx, "/skip/keep", []byte("k")), ShouldBeNil)
			So(driver.PutContent(ctx, "/skip/pruned/child", []byte("c")), ShouldBeNil)

			visited := []string{}

			err := driver.Walk(ctx, "/skip", func(info storagedriver.FileInfo) error {
				visited = append(visited, info.Path())

				if info.Path() == "/skip/pruned" {
					return storagedriver.ErrSkipDir
				}

				return nil
			})
			So(err, ShouldBeNil)
			So(visited, ShouldContain, "/skip/keep")
			So(visited, ShouldContain, "/skip/pruned")
			So(visited, ShouldNotContain, "/skip/pruned/child")
		})

		Convey("Walk continues to the next sibling on ErrSkipDir for a file", func() {
			So(driver.PutContent(ctx, "/halt/a", []byte("1")), ShouldBeNil)
			So(driver.PutContent(ctx, "/halt/b", []byte("2")), ShouldBeNil)

			visited := []string{}

			err := driver.Walk(ctx, "/halt", func(info storagedriver.FileInfo) error {
				visited = append(visited, info.Path())

				if info.Path() == "/halt/a" {
					return storagedriver.ErrSkipDir
				}

				return nil
			})
			So(err, ShouldBeNil)
			So(visited, ShouldResemble, []string{"/halt/a", "/halt/b"})
		})

		Convey("Walk stops entirely on ErrFilledBuffer, never reaching later siblings", func() {
			So(driver.PutContent(ctx, "/fill/a/one", []byte("1")), ShouldBeNil)
			So(driver.PutContent(ctx, "/fill/b", []byte("2")), ShouldBeNil)

			visited := []string{}

			err := driver.Walk(ctx, "/fill", func(info storagedriver.FileInfo) error {
				visited = append(visited, info.Path())

				if info.Path() == "/fill/a/one" {
					return storagedriver.ErrFilledBuffer
				}

				return nil
			})
			So(err, ShouldBeNil)
			So(visited, ShouldContain, "/fill/a")
			So(visited, ShouldContain, "/fill/a/one")
			So(visited, ShouldNotContain, "/fill/b")
		})

		Convey("Walk on a missing path is PathNotFoundError", func() {
			err := driver.Walk(ctx, "/nope", func(storagedriver.FileInfo) error {
				return nil
			})

			var notFound storagedriver.PathNotFoundError
			So(errors.As(err, &notFound), ShouldBeTrue)
		})

		Convey("Walk tolerates a directory that vanishes between listing and recursing into it", func() {
			So(driver.PutContent(ctx, "/vanish/keep", []byte("k")), ShouldBeNil)
			So(driver.PutContent(ctx, "/vanish/gone/child", []byte("c")), ShouldBeNil)

			visited := []string{}

			err := driver.Walk(ctx, "/vanish", func(info storagedriver.FileInfo) error {
				visited = append(visited, info.Path())

				// Simulate concurrent GC: by the time Walk recurses into
				// "/vanish/gone" (right after this callback returns), it is
				// already gone. Distribution's own WalkFallback tolerates
				// exactly this ("repository was removed in between listing
				// and enumeration. Ignore it."); the sibling that comes
				// after it must still be visited.
				if info.Path() == "/vanish/gone" {
					So(driver.Delete(ctx, "/vanish/gone"), ShouldBeNil)
				}

				return nil
			})
			So(err, ShouldBeNil)
			So(visited, ShouldContain, "/vanish/keep")
			So(visited, ShouldContain, "/vanish/gone")
			So(visited, ShouldNotContain, "/vanish/gone/child")
		})

		Convey("Walk aborts on a walkFn PathNotFoundError inside a nested directory", func() {
			So(driver.PutContent(ctx, "/nested/dir/file", []byte("f")), ShouldBeNil)

			err := driver.Walk(ctx, "/nested", func(info storagedriver.FileInfo) error {
				if info.Path() == "/nested/dir/file" {
					return storagedriver.PathNotFoundError{Path: info.Path()}
				}

				return nil
			})

			var notFound storagedriver.PathNotFoundError
			So(errors.As(err, &notFound), ShouldBeTrue)
		})

		Convey("RedirectURL returns empty so blobs are proxied", func() {
			url, err := driver.RedirectURL(nil, "/blob")
			So(err, ShouldBeNil)
			So(url, ShouldBeEmpty)
		})
	})
}
