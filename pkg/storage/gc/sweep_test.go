package gc_test

import (
	"context"
	"os"
	"path"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/gc"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

// listingStore counts how the repositories of a store are looked up. afterListing, if set,
// runs once GetRepositories has its list. validateErrs are what ValidateRepo answers for the
// repositories they name.
type listingStore struct {
	storageTypes.ImageStore

	listings     atomic.Int64
	lookups      atomic.Int64
	afterListing func()
	validateErrs map[string]error
}

func (store *listingStore) ValidateRepo(name string) (bool, error) {
	if err, ok := store.validateErrs[name]; ok {
		return false, err
	}

	return store.ImageStore.ValidateRepo(name)
}

func (store *listingStore) GetRepositories() ([]string, error) {
	store.listings.Add(1)

	repos, err := store.ImageStore.GetRepositories()

	if store.afterListing != nil {
		store.afterListing()
	}

	return repos, err
}

func (store *listingStore) GetNextRepository(processedRepos map[string]struct{}) (string, error) {
	store.lookups.Add(1)

	return store.ImageStore.GetNextRepository(processedRepos)
}

func TestGarbageCollectSweepListing(t *testing.T) {
	Convey("A GC sweep", t, func() {
		logPath := path.Join(t.TempDir(), "zot.log")

		logFile, err := os.Create(logPath)
		So(err, ShouldBeNil)

		defer logFile.Close()

		log := zlog.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, log, metrics, nil, nil, nil, nil)
		repos := []string{"a/repo", "b", "c/repo"}

		for _, repo := range repos {
			err := WriteImageToFileSystem(CreateRandomImage(), repo, "v1",
				storage.StoreController{DefaultStore: imgStore})
			So(err, ShouldBeNil)
		}

		store := &listingStore{ImageStore: imgStore}
		opts := gc.Options{
			Delay:             time.Hour,
			MaxSchedulerDelay: 10 * time.Millisecond,
			ImageRetention:    config.ImageRetention{Delay: time.Hour},
		}
		sch := scheduler.NewScheduler(config.New(), metrics, log)

		logs := func() string {
			data, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)

			return string(data)
		}

		Convey("lists the repositories once, and collects each of them", func() {
			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(store.listings.Load(), ShouldEqual, 1)
			So(store.lookups.Load(), ShouldEqual, 0)

			for _, repo := range repos {
				So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, repo))
			}
		})

		Convey("has nothing to collect in a repository deleted after it listed them", func() {
			var removeErr error

			store.afterListing = func() {
				removeErr = os.RemoveAll(path.Join(rootDir, "b"))
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(store.listings.Load(), ShouldEqual, 1)
			So(removeErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(logs(), ShouldContainSubstring, "skipping gc of "+path.Join(rootDir, "b"))
			So(logs(), ShouldNotContainSubstring, "failed to run GC for")
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "a/repo"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "c/repo"))
		})

		Convey("still reports a repository which lost only its index.json after it listed them", func() {
			var removeErr error

			store.afterListing = func() {
				removeErr = os.Remove(path.Join(rootDir, "b", "index.json"))
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(store.listings.Load(), ShouldEqual, 1)
			So(removeErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldNotBeEmpty)
			So(logs(), ShouldNotContainSubstring, "skipping gc of")
			So(logs(), ShouldContainSubstring, "failed to run GC for "+path.Join(rootDir, "b"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "a/repo"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "c/repo"))

			_, err := os.Stat(path.Join(rootDir, "b", "blobs"))
			So(err, ShouldBeNil)
		})

		Convey("still reports a deleted repository when storage fails to say that it is gone", func() {
			var removeErr error

			store.afterListing = func() {
				removeErr = os.RemoveAll(path.Join(rootDir, "b"))
				store.validateErrs = map[string]error{"b": errclass.MarkTransient(os.ErrDeadlineExceeded)}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(removeErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldNotBeEmpty)
			So(logs(), ShouldNotContainSubstring, "skipping gc of")
			So(logs(), ShouldContainSubstring, "failed to run GC for "+path.Join(rootDir, "b"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "a/repo"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "c/repo"))
		})

		Convey("leaves CleanRepo failing on a deleted repository", func() {
			So(os.RemoveAll(path.Join(rootDir, "b")), ShouldBeNil)

			err := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).CleanRepo(context.Background(), "b")
			So(err, ShouldEqual, zerr.ErrRepoNotFound)
			So(logs(), ShouldNotContainSubstring, "skipping gc of")
		})

		Convey("leaves a run requested for one repository failing when that repository is deleted", func() {
			windowOpts := opts
			windowOpts.TimeWindow = timeWindowExcludingNow() // keep the periodic sweep out of the way

			onDemand := gc.NewGarbageCollect(store, nil, windowOpts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			So(onDemand.CleanRepoNow("b"), ShouldBeNil)
			So(os.RemoveAll(path.Join(rootDir, "b")), ShouldBeNil)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool {
				status, _ := onDemand.RepoStatus("b")

				return !status.Running
			}), ShouldBeTrue)

			status, found := onDemand.RepoStatus("b")
			So(found, ShouldBeTrue)
			So(status.Error, ShouldContainSubstring, zerr.ErrRepoNotFound.Error())
			So(logs(), ShouldContainSubstring, "failed to run GC for "+path.Join(rootDir, "b"))
		})
	})
}
