package sftp //nolint:testpackage // white-box test: needs the unexported moveFallback and driver.pool

import (
	"context"
	"errors"
	"os"
	"path"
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
			// ENOTEMPTY, not a not-exist error, so moveFallback must return
			// the failure rather than proceed to Rename.
			err := driver.moveFallback(ctx, "/fsrc3", "/populated")
			So(err, ShouldNotBeNil)
		})

		Convey("Move creates destination parents", func() {
			So(driver.PutContent(ctx, "/orphan", []byte("x")), ShouldBeNil)
			So(driver.Move(ctx, "/orphan", "/a/b/c/adopted"), ShouldBeNil)

			content, err := driver.GetContent(ctx, "/a/b/c/adopted")
			So(err, ShouldBeNil)
			So(string(content), ShouldEqual, "x")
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

		Convey("Walk stops the current directory's remaining siblings on ErrSkipDir for a file", func() {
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
			So(visited, ShouldResemble, []string{"/halt/a"})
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

		Convey("RedirectURL returns empty so blobs are proxied", func() {
			url, err := driver.RedirectURL(nil, "/blob")
			So(err, ShouldBeNil)
			So(url, ShouldBeEmpty)
		})
	})
}
