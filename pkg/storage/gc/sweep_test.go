package gc_test

import (
	"context"
	"os"
	"path"
	"strings"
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

// listingStore counts how the repositories of a store are looked up. beforeListing, if set,
// runs before GetRepositories reads the store; afterListing, if set, runs once GetRepositories
// has its list, both receiving the 1-based listing count. failOnWalk, when non-zero, makes that
// listing return listErr after running afterListing. validateErrs are what ValidateRepo answers
// for the repositories they name.
type listingStore struct {
	storageTypes.ImageStore

	listings      atomic.Int64
	lookups       atomic.Int64
	beforeListing func(walk int64)
	afterListing  func(walk int64)
	failOnWalk    int64
	listErr       error
	validateErrs  map[string]error
}

func (store *listingStore) ValidateRepo(name string) (bool, error) {
	if err, ok := store.validateErrs[name]; ok {
		return false, err
	}

	return store.ImageStore.ValidateRepo(name)
}

func (store *listingStore) GetRepositories() ([]string, error) {
	walk := store.listings.Add(1)

	if store.beforeListing != nil {
		store.beforeListing(walk)
	}

	if store.failOnWalk > 0 && walk == store.failOnWalk {
		if store.afterListing != nil {
			store.afterListing(walk)
		}

		return nil, store.listErr
	}

	repos, err := store.ImageStore.GetRepositories()

	if store.afterListing != nil {
		store.afterListing(walk)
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

		Convey("walks until a walk adds no new repository, and collects each of them once", func() {
			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(store.listings.Load(), ShouldEqual, 2)
			So(store.lookups.Load(), ShouldEqual, 0)

			logData := logs()
			for _, repo := range repos {
				So(strings.Count(logData, "gc successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
			}
		})

		Convey("stops after a single listing on an empty store", func() {
			emptyDir := t.TempDir()
			emptyStore := &listingStore{
				ImageStore: local.NewImageStore(emptyDir, false, false, log, metrics, nil, nil, nil, nil),
			}

			onDemand := gc.NewGarbageCollect(emptyStore, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(emptyStore.listings.Load(), ShouldEqual, 1)
			So(emptyStore.lookups.Load(), ShouldEqual, 0)
		})

		Convey("collects a repository created after the first listing and before that slice is empty", func() {
			var createErr error

			store.afterListing = func(walk int64) {
				if walk == 1 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(createErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(store.listings.Load(), ShouldEqual, 3)
			So(store.lookups.Load(), ShouldEqual, 0)

			logData := logs()
			for _, repo := range append(repos, "late/repo") {
				So(strings.Count(logData, "gc successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
			}
		})

		Convey("leaves a repository that appears only during the final walk for the next sweep", func() {
			var createErr error

			store.afterListing = func(walk int64) {
				if walk == 2 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "too-late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			firstFinish := onDemand.Status().FinishedAt
			So(createErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(store.listings.Load(), ShouldEqual, 2)

			logData := logs()
			So(logData, ShouldNotContainSubstring, "gc successfully completed for "+path.Join(rootDir, "too-late/repo"))

			// The next sweep picks it up.
			So(onDemand.SweepNow(), ShouldBeNil)
			So(waitFor(func() bool {
				status := onDemand.Status()

				return !status.Running && status.FinishedAt.After(firstFinish)
			}), ShouldBeTrue)
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "too-late/repo"))
		})

		Convey("does not re-collect a repository that receives a new tag after being handed out", func() {
			var tagErr error

			store.beforeListing = func(walk int64) {
				if walk == 2 {
					tagErr = WriteImageToFileSystem(CreateRandomImage(), "a/repo", "v2",
						storage.StoreController{DefaultStore: imgStore})
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(tagErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(store.listings.Load(), ShouldEqual, 2)
			So(strings.Count(logs(), "gc successfully completed for "+path.Join(rootDir, "a/repo")), ShouldEqual, 1)
		})

		Convey("retries a failed re-walk without re-running repositories already handed out", func() {
			var createErr error

			store.failOnWalk = 2
			store.listErr = zerr.ErrStorageTransient
			store.afterListing = func(walk int64) {
				if walk == 2 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(createErr, ShouldBeNil)
			So(store.listings.Load(), ShouldEqual, 4)

			logData := logs()
			for _, repo := range append(repos, "late/repo") {
				So(strings.Count(logData, "gc successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
			}
		})

		Convey("has nothing to collect in a repository deleted after it listed them", func() {
			var removeErr error

			store.afterListing = func(walk int64) {
				if walk == 1 {
					removeErr = os.RemoveAll(path.Join(rootDir, "b"))
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(store.listings.Load(), ShouldEqual, 2)
			So(removeErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)
			So(logs(), ShouldContainSubstring, "skipping gc of "+path.Join(rootDir, "b"))
			So(logs(), ShouldNotContainSubstring, "failed to run GC for")
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "a/repo"))
			So(logs(), ShouldContainSubstring, "gc successfully completed for "+path.Join(rootDir, "c/repo"))
		})

		Convey("still reports a repository which lost only its index.json after it listed them", func() {
			var removeErr error

			store.afterListing = func(walk int64) {
				if walk == 1 {
					removeErr = os.Remove(path.Join(rootDir, "b", "index.json"))
				}
			}

			onDemand := gc.NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitFor(func() bool { return !onDemand.Status().FinishedAt.IsZero() }), ShouldBeTrue)
			So(store.listings.Load(), ShouldEqual, 2)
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

			store.afterListing = func(walk int64) {
				if walk == 1 {
					removeErr = os.RemoveAll(path.Join(rootDir, "b"))
					store.validateErrs = map[string]error{"b": errclass.MarkTransient(os.ErrDeadlineExceeded)}
				}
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
