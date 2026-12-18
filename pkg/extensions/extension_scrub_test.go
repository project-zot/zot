//go:build scrub

package extensions_test

import (
	"os"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
)

// listingStore counts how the repositories of a store are looked up. afterListing, if set,
// runs once GetRepositories has its list, receiving the 1-based listing count. failOnWalk,
// when non-zero, makes that listing return listErr after running afterListing.
type listingStore struct {
	storageTypes.ImageStore

	listings     atomic.Int64
	lookups      atomic.Int64
	afterListing func(walk int64)
	failOnWalk   int64
	listErr      error
}

func (store *listingStore) GetRepositories() ([]string, error) {
	walk := store.listings.Add(1)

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

func TestScrubGeneratorListing(t *testing.T) {
	Convey("A scrub run walks until a walk adds no new repository, and checks each of them once", t, func() {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		logger := log.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, logger, metrics, nil, nil, nil, nil)
		repos := []string{"a/repo", "b", "c/repo"}

		for _, repo := range repos {
			err := WriteImageToFileSystem(CreateRandomImage(), repo, "v1",
				storage.StoreController{DefaultStore: imgStore})
			So(err, ShouldBeNil)
		}

		store := &listingStore{ImageStore: imgStore}
		enabled := true

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: &extconf.ScrubConfig{Enable: &enabled, Interval: time.Hour},
		}

		sch := scheduler.NewScheduler(conf, metrics, logger)

		extensions.EnableScrubExtension(conf, logger, storage.StoreController{DefaultStore: store}, sch)

		sch.RunScheduler()
		defer sch.Shutdown()

		for _, repo := range repos {
			found, err := test.ReadLogFileAndSearchString(logPath,
				"scrub successfully completed for "+path.Join(rootDir, repo), time.Minute)
			So(err, ShouldBeNil)
			So(found, ShouldBeTrue)
		}

		foundDone, err := test.ReadLogFileAndSearchString(logPath, "generator is done", time.Minute)
		So(err, ShouldBeNil)
		So(foundDone, ShouldBeTrue)

		So(store.listings.Load(), ShouldEqual, 2)
		So(store.lookups.Load(), ShouldEqual, 0)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldNotContainSubstring, "failed to run scrub for")

		for _, repo := range repos {
			So(strings.Count(string(data), "scrub successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
		}
	})

	Convey("A scrub run picks up a repository created after the first listing and before that slice is empty", t, func() {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		logger := log.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, logger, metrics, nil, nil, nil, nil)
		repos := []string{"a/repo", "b", "c/repo"}

		for _, repo := range repos {
			err := WriteImageToFileSystem(CreateRandomImage(), repo, "v1",
				storage.StoreController{DefaultStore: imgStore})
			So(err, ShouldBeNil)
		}

		var createErr error

		store := &listingStore{
			ImageStore: imgStore,
			afterListing: func(walk int64) {
				if walk == 1 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			},
		}
		enabled := true

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: &extconf.ScrubConfig{Enable: &enabled, Interval: time.Hour},
		}

		sch := scheduler.NewScheduler(conf, metrics, logger)

		extensions.EnableScrubExtension(conf, logger, storage.StoreController{DefaultStore: store}, sch)

		sch.RunScheduler()
		defer sch.Shutdown()

		for _, repo := range append(repos, "late/repo") {
			found, err := test.ReadLogFileAndSearchString(logPath,
				"scrub successfully completed for "+path.Join(rootDir, repo), time.Minute)
			So(err, ShouldBeNil)
			So(found, ShouldBeTrue)
		}

		foundDone, err := test.ReadLogFileAndSearchString(logPath, "generator is done", time.Minute)
		So(err, ShouldBeNil)
		So(foundDone, ShouldBeTrue)

		So(createErr, ShouldBeNil)
		So(store.listings.Load(), ShouldEqual, 3)
		So(store.lookups.Load(), ShouldEqual, 0)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)

		for _, repo := range append(repos, "late/repo") {
			So(strings.Count(string(data), "scrub successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
		}
	})

	Convey("A scrub run leaves a repository appearing only during the final walk for the next run", t, func() {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		logger := log.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, logger, metrics, nil, nil, nil, nil)
		repos := []string{"a/repo", "b"}

		for _, repo := range repos {
			err := WriteImageToFileSystem(CreateRandomImage(), repo, "v1",
				storage.StoreController{DefaultStore: imgStore})
			So(err, ShouldBeNil)
		}

		var createErr error

		store := &listingStore{
			ImageStore: imgStore,
			afterListing: func(walk int64) {
				if walk == 2 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "too-late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			},
		}
		enabled := true

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: &extconf.ScrubConfig{Enable: &enabled, Interval: time.Hour},
		}

		sch := scheduler.NewScheduler(conf, metrics, logger)

		extensions.EnableScrubExtension(conf, logger, storage.StoreController{DefaultStore: store}, sch)

		sch.RunScheduler()
		defer sch.Shutdown()

		for _, repo := range repos {
			found, err := test.ReadLogFileAndSearchString(logPath,
				"scrub successfully completed for "+path.Join(rootDir, repo), time.Minute)
			So(err, ShouldBeNil)
			So(found, ShouldBeTrue)
		}

		foundDone, err := test.ReadLogFileAndSearchString(logPath, "generator is done", time.Minute)
		So(err, ShouldBeNil)
		So(foundDone, ShouldBeTrue)

		So(createErr, ShouldBeNil)
		So(store.listings.Load(), ShouldEqual, 2)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldNotContainSubstring, "scrub successfully completed for "+path.Join(rootDir, "too-late/repo"))
	})

	Convey("A failed listing returns an error and retries on the next tick", t, func() {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		logger := log.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, logger, metrics, nil, nil, nil, nil)
		err := WriteImageToFileSystem(CreateRandomImage(), "a/repo", "v1",
			storage.StoreController{DefaultStore: imgStore})
		So(err, ShouldBeNil)

		store := &listingStore{
			ImageStore: imgStore,
			failOnWalk: 1,
			listErr:    zerr.ErrStorageTransient,
		}

		enabled := true

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: &extconf.ScrubConfig{Enable: &enabled, Interval: time.Hour},
		}

		sch := scheduler.NewScheduler(conf, metrics, logger)

		extensions.EnableScrubExtension(conf, logger, storage.StoreController{DefaultStore: store}, sch)

		sch.RunScheduler()
		defer sch.Shutdown()

		foundErr, err := test.ReadLogFileAndSearchString(logPath, "failed to execute generator", time.Minute)
		So(err, ShouldBeNil)
		So(foundErr, ShouldBeTrue)

		foundDone, err := test.ReadLogFileAndSearchString(logPath,
			"scrub successfully completed for "+path.Join(rootDir, "a/repo"), time.Minute)
		So(err, ShouldBeNil)
		So(foundDone, ShouldBeTrue)

		foundGenDone, err := test.ReadLogFileAndSearchString(logPath, "generator is done", time.Minute)
		So(err, ShouldBeNil)
		So(foundGenDone, ShouldBeTrue)

		So(store.listings.Load(), ShouldEqual, 3)
		So(store.lookups.Load(), ShouldEqual, 0)
	})

	Convey("A failed re-walk retries without re-running repositories already handed out", t, func() {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		logger := log.NewLoggerWithWriter("debug", logFile)
		metrics := monitoring.NewNopMetricServer()
		rootDir := t.TempDir()

		imgStore := local.NewImageStore(rootDir, false, false, logger, metrics, nil, nil, nil, nil)
		repos := []string{"a/repo", "b"}

		for _, repo := range repos {
			err := WriteImageToFileSystem(CreateRandomImage(), repo, "v1",
				storage.StoreController{DefaultStore: imgStore})
			So(err, ShouldBeNil)
		}

		var createErr error

		store := &listingStore{
			ImageStore: imgStore,
			failOnWalk: 2,
			listErr:    zerr.ErrStorageTransient,
			afterListing: func(walk int64) {
				if walk == 2 {
					createErr = WriteImageToFileSystem(CreateRandomImage(), "late/repo", "v1",
						storage.StoreController{DefaultStore: imgStore})
				}
			},
		}

		enabled := true

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: &extconf.ScrubConfig{Enable: &enabled, Interval: time.Hour},
		}

		sch := scheduler.NewScheduler(conf, metrics, logger)

		extensions.EnableScrubExtension(conf, logger, storage.StoreController{DefaultStore: store}, sch)

		sch.RunScheduler()
		defer sch.Shutdown()

		foundErr, err := test.ReadLogFileAndSearchString(logPath, "failed to execute generator", time.Minute)
		So(err, ShouldBeNil)
		So(foundErr, ShouldBeTrue)

		for _, repo := range append(repos, "late/repo") {
			found, err := test.ReadLogFileAndSearchString(logPath,
				"scrub successfully completed for "+path.Join(rootDir, repo), time.Minute)
			So(err, ShouldBeNil)
			So(found, ShouldBeTrue)
		}

		foundGenDone, err := test.ReadLogFileAndSearchString(logPath, "generator is done", time.Minute)
		So(err, ShouldBeNil)
		So(foundGenDone, ShouldBeTrue)

		So(createErr, ShouldBeNil)
		So(store.listings.Load(), ShouldEqual, 4)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)

		for _, repo := range append(repos, "late/repo") {
			So(strings.Count(string(data), "scrub successfully completed for "+path.Join(rootDir, repo)), ShouldEqual, 1)
		}
	})
}
