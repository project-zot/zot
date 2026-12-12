//go:build !metrics

package gc

import (
	"context"
	"errors"
	"os"
	"path"
	"strconv"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

func TestGCDeletedMetrics(t *testing.T) {
	trueVal := true

	Convey("Given a repo with a kept and a deletable tag", t, func() {
		dir := t.TempDir()

		log := zlog.NewTestLogger()
		audit := zlog.NewAuditLogger("debug", "")

		metrics := monitoring.NewMetricsServer(true, log)
		defer metrics.Stop()

		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		imgStore := local.NewImageStore(dir, true, true, log, metrics, nil, cacheDriver, nil, nil)

		err := WriteImageToFileSystem(CreateDefaultImage(), repoName, "keep-me",
			storage.StoreController{DefaultStore: imgStore})
		So(err, ShouldBeNil)
		err = WriteImageToFileSystem(CreateDefaultImage(), repoName, "delete-me",
			storage.StoreController{DefaultStore: imgStore})
		So(err, ShouldBeNil)

		retentionPolicies := []config.RetentionPolicy{
			{
				Repositories:   []string{"**"},
				DeleteUntagged: &trueVal,
				KeepTags: []config.KeepTagsPolicy{
					{Patterns: []string{"keep-me"}},
				},
			},
		}

		Convey("DryRun should not emit deleted metrics", func() {
			gc := NewGarbageCollect(imgStore, nil, Options{
				Delay: 1 * time.Millisecond,
				ImageRetention: config.ImageRetention{
					Delay:    1 * time.Millisecond,
					DryRun:   true,
					Policies: retentionPolicies,
				},
			}, audit, log, metrics)

			err = gc.CleanRepo(context.Background(), repoName)
			So(err, ShouldBeNil)

			So(gcDeletedCount(metrics, "manifest"), ShouldEqual, 0)
		})

		Convey("Real GC should emit deleted metrics", func() {
			gc := NewGarbageCollect(imgStore, nil, Options{
				Delay: 1 * time.Millisecond,
				ImageRetention: config.ImageRetention{
					Delay:    1 * time.Millisecond,
					Policies: retentionPolicies,
				},
			}, audit, log, metrics)

			err = gc.CleanRepo(context.Background(), repoName)
			So(err, ShouldBeNil)

			So(gcDeletedCount(metrics, "manifest"), ShouldBeGreaterThan, 0)
		})
	})
}

func gcDeletedCount(metrics monitoring.MetricServer, artifactType string) int {
	data := metrics.ReceiveMetrics()

	metricsCopy, ok := data.(monitoring.MetricsCopy)
	if !ok {
		return -1
	}

	for _, counter := range metricsCopy.Counters {
		if counter.Name == "zot.gc.deleted" &&
			len(counter.LabelValues) > 0 && counter.LabelValues[0] == artifactType {
			return counter.Count
		}
	}

	return 0
}

type sweepAfterListingStore struct {
	storageTypes.ImageStore

	afterListing func()
}

func (store *sweepAfterListingStore) GetRepositories() ([]string, error) {
	repos, err := store.ImageStore.GetRepositories()
	if store.afterListing != nil {
		store.afterListing()
	}

	return repos, err
}

func gcRunsCount(metrics monitoring.MetricServer, hasError bool) int {
	metricsCopy, ok := metrics.ReceiveMetrics().(monitoring.MetricsCopy)
	if !ok {
		return -1
	}

	want := strconv.FormatBool(hasError)

	for _, counter := range metricsCopy.Counters {
		if counter.Name == "zot.gc.runs" &&
			len(counter.LabelValues) == 1 && counter.LabelValues[0] == want {
			return counter.Count
		}
	}

	return 0
}

func gcDurationCount(metrics monitoring.MetricServer) int {
	metricsCopy, ok := metrics.ReceiveMetrics().(monitoring.MetricsCopy)
	if !ok {
		return -1
	}

	for _, summary := range metricsCopy.Summaries {
		if summary.Name == "zot.gc.duration.seconds" {
			return summary.Count
		}
	}

	return 0
}

func waitForSweepDone(onDemand *OnDemand) bool {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !onDemand.Status().FinishedAt.IsZero() {
			return true
		}

		time.Sleep(10 * time.Millisecond)
	}

	return false
}

func TestGCDeletedRepoSweepMetrics(t *testing.T) {
	Convey("Given a store with one repository and metrics enabled", t, func() {
		dir := t.TempDir()
		log := zlog.NewTestLogger()

		metrics := monitoring.NewMetricsServer(true, log)
		defer metrics.Stop()

		imgStore := local.NewImageStore(dir, false, false, log, metrics, nil, nil, nil, nil)
		err := WriteImageToFileSystem(CreateRandomImage(), "b", "v1",
			storage.StoreController{DefaultStore: imgStore})
		So(err, ShouldBeNil)

		opts := Options{
			Delay:             time.Hour,
			MaxSchedulerDelay: 10 * time.Millisecond,
			ImageRetention:    config.ImageRetention{Delay: time.Hour},
		}

		Convey("a sweep skipping a deleted repository records lock timings but no GC run or duration", func() {
			var removeErr error

			store := &sweepAfterListingStore{
				ImageStore: imgStore,
				afterListing: func() {
					removeErr = os.RemoveAll(path.Join(dir, "b"))
				},
			}
			sch := scheduler.NewScheduler(config.New(), metrics, log)

			onDemand := NewGarbageCollect(store, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitForSweepDone(onDemand), ShouldBeTrue)
			So(removeErr, ShouldBeNil)
			So(onDemand.Status().Error, ShouldBeEmpty)

			So(gcRunsCount(metrics, false), ShouldEqual, 0)
			So(gcRunsCount(metrics, true), ShouldEqual, 0)
			So(gcDurationCount(metrics), ShouldEqual, 0)

			waitCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockWait)
			So(waitCount, ShouldEqual, 1)

			holdCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockHold)
			So(holdCount, ShouldEqual, 1)
		})

		Convey("CleanRepo on a deleted repository records an error run, duration, and lock timings", func() {
			So(os.RemoveAll(path.Join(dir, "b")), ShouldBeNil)

			err := NewGarbageCollect(imgStore, nil, opts, nil, log, metrics).
				CleanRepo(context.Background(), "b")
			So(errors.Is(err, zerr.ErrRepoNotFound), ShouldBeTrue)

			So(gcRunsCount(metrics, false), ShouldEqual, 0)
			So(gcRunsCount(metrics, true), ShouldEqual, 1)
			So(gcDurationCount(metrics), ShouldEqual, 1)

			waitCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockWait)
			So(waitCount, ShouldEqual, 1)

			holdCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockHold)
			So(holdCount, ShouldEqual, 1)
		})

		Convey("a normal sweep records a successful run, duration, and lock timings", func() {
			sch := scheduler.NewScheduler(config.New(), metrics, log)

			onDemand := NewGarbageCollect(imgStore, nil, opts, nil, log, metrics).
				CleanImageStorePeriodically(time.Hour, sch)

			sch.RunScheduler()
			defer sch.Shutdown()

			So(waitForSweepDone(onDemand), ShouldBeTrue)
			So(onDemand.Status().Error, ShouldBeEmpty)

			So(gcRunsCount(metrics, false), ShouldEqual, 1)
			So(gcRunsCount(metrics, true), ShouldEqual, 0)
			So(gcDurationCount(metrics), ShouldEqual, 1)

			waitCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockWait)
			So(waitCount, ShouldEqual, 1)

			holdCount, _ := cleanRepoTime(metrics, storageConstants.StoragePartLockHold)
			So(holdCount, ShouldEqual, 1)
		})
	})
}
