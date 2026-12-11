//go:build scrub

package scrub_test

import (
	"context"
	"io"
	"os"
	"path"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/extensions/scrub"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/storage/cache"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	test "zotregistry.dev/zot/v2/pkg/test/common"
	. "zotregistry.dev/zot/v2/pkg/test/image-utils"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
	ociutils "zotregistry.dev/zot/v2/pkg/test/oci-utils"
)

const (
	repoName = "test"
)

func TestScrubExtension(t *testing.T) {
	Convey("Blobs integrity not affected", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()
		conf.HTTP.Port = "0"

		dir := t.TempDir()
		subdir := t.TempDir()

		conf.Storage.RootDirectory = dir
		conf.Storage.Dedupe = false
		conf.Storage.GC = false

		substore := config.StorageConfig{RootDirectory: subdir}
		conf.Storage.SubPaths = map[string]config.StorageConfig{"/a": substore}
		logWriter := io.MultiWriter(os.Stdout, logFile)
		trueValue := true
		scrubConfig := &extconf.ScrubConfig{
			Enable:   &trueValue,
			Interval: 2 * time.Second,
		}
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: scrubConfig,
		}

		ctlr := api.NewController(conf)
		ctlr.Log = log.NewLoggerWithWriter("debug", logWriter)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log.NewTestLogger())
		err := WriteImageToFileSystem(CreateDefaultVulnerableImage(), repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		cm := test.NewControllerManager(ctlr)
		cm.StartAndWait()
		defer cm.StopServer()

		found, err := test.ReadLogFileAndSearchString(logPath, "blobs/manifest ok", 2*time.Minute)
		So(err, ShouldBeNil)
		So(found, ShouldBeTrue)
	})

	Convey("Blobs integrity affected", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()
		conf.HTTP.Port = "0"

		dir := t.TempDir()

		conf.Storage.RootDirectory = dir
		conf.Storage.Dedupe = false
		conf.Storage.GC = false

		logWriter := io.MultiWriter(os.Stdout, logFile)
		trueValue := true
		scrubConfig := &extconf.ScrubConfig{
			Enable:   &trueValue,
			Interval: 2 * time.Second,
		}
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: scrubConfig,
		}

		ctlr := api.NewController(conf)
		ctlr.Log = log.NewLoggerWithWriter("debug", logWriter)
		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log.NewTestLogger())
		image := CreateDefaultVulnerableImage()
		err := WriteImageToFileSystem(image, repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		layerDigest := image.Manifest.Layers[0].Digest

		err = os.Remove(path.Join(dir, repoName, "blobs/sha256", layerDigest.Encoded()))
		if err != nil {
			panic(err)
		}

		cm := test.NewControllerManager(ctlr)
		cm.StartAndWait()
		defer cm.StopServer()

		found, err := test.ReadLogFileAndSearchString(logPath, "blobs/manifest affected", 2*time.Minute)
		So(err, ShouldBeNil)
		So(found, ShouldBeTrue)
	})

	Convey("Generator error - not enough permissions to access root directory", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()
		conf.HTTP.Port = "0"

		dir := t.TempDir()

		conf.Storage.RootDirectory = dir
		conf.Storage.Dedupe = false
		conf.Storage.GC = false

		logWriter := io.MultiWriter(os.Stdout, logFile)
		trueValue := true
		scrubConfig := &extconf.ScrubConfig{
			Enable:   &trueValue,
			Interval: 2 * time.Second,
		}
		conf.Extensions = &extconf.ExtensionConfig{
			Scrub: scrubConfig,
		}

		ctlr := api.NewController(conf)
		ctlr.Log = log.NewLoggerWithWriter("debug", logWriter)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log.NewTestLogger())
		image := CreateDefaultVulnerableImage()

		err := WriteImageToFileSystem(image, repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		So(os.Chmod(path.Join(dir, repoName), 0o000), ShouldBeNil)

		cm := test.NewControllerManager(ctlr)
		cm.StartAndWait()
		defer cm.StopServer()

		found, err := test.ReadLogFileAndSearchString(logPath, "failed to execute generator", 1*time.Minute)
		So(err, ShouldBeNil)
		So(found, ShouldBeTrue)

		So(os.Chmod(path.Join(dir, repoName), 0o755), ShouldBeNil)
	})
}

func TestRunScrubRepo(t *testing.T) {
	Convey("Blobs integrity not affected", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{}
		conf.Extensions.Lint = &extconf.LintConfig{}

		dir := t.TempDir()
		logWriter := io.MultiWriter(os.Stdout, logFile)
		log := log.NewLoggerWithWriter("debug", logWriter)
		metrics := monitoring.NewNopMetricServer()
		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		imgStore := local.NewImageStore(dir, true,
			true, log, metrics, nil, cacheDriver, nil, nil)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log)
		image := CreateDefaultVulnerableImage()

		err := WriteImageToFileSystem(image, repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		err = scrub.RunScrubRepo(context.Background(), imgStore, repoName, log)
		So(err, ShouldBeNil)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldContainSubstring, "blobs/manifest ok")
	})

	Convey("Blobs integrity affected", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()

		conf.Extensions = &extconf.ExtensionConfig{}
		conf.Extensions.Lint = &extconf.LintConfig{}

		dir := t.TempDir()
		logWriter := io.MultiWriter(os.Stdout, logFile)
		log := log.NewLoggerWithWriter("debug", logWriter)
		metrics := monitoring.NewNopMetricServer()
		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		imgStore := local.NewImageStore(dir, true,
			true, log, metrics, nil, cacheDriver, nil, nil)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log)
		image := CreateDefaultVulnerableImage()

		err := WriteImageToFileSystem(image, repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		layerDigest := image.Manifest.Layers[0].Digest

		err = os.Remove(path.Join(dir, repoName, "blobs/sha256", layerDigest.Encoded()))
		if err != nil {
			panic(err)
		}

		err = scrub.RunScrubRepo(context.Background(), imgStore, repoName, log)
		So(err, ShouldBeNil)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldContainSubstring, "blobs/manifest affected")
	})

	Convey("CheckRepo error - not enough permissions to access root directory", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		conf := config.New()
		conf.Extensions = &extconf.ExtensionConfig{}
		conf.Extensions.Lint = &extconf.LintConfig{}

		dir := t.TempDir()
		logWriter := io.MultiWriter(os.Stdout, logFile)
		log := log.NewLoggerWithWriter("debug", logWriter)
		metrics := monitoring.NewNopMetricServer()
		cacheDriver, _ := storage.Create("boltdb", cache.BoltDBDriverParameters{
			RootDir:     dir,
			Name:        "cache",
			UseRelPaths: true,
		}, log)
		imgStore := local.NewImageStore(dir, true, true, log, metrics, nil, cacheDriver, nil, nil)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log)
		image := CreateDefaultVulnerableImage()

		err := WriteImageToFileSystem(image, repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		So(os.Chmod(path.Join(dir, repoName), 0o000), ShouldBeNil)

		err = scrub.RunScrubRepo(context.Background(), imgStore, repoName, log)
		So(err, ShouldNotBeNil)

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldContainSubstring,
			"failed to run scrub for "+imgStore.RootDir())
		So(os.Chmod(path.Join(dir, repoName), 0o755), ShouldBeNil)
	})
}

func TestRunScrubRepoDeleted(t *testing.T) {
	Convey("A repository deleted from a local store", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		dir := t.TempDir()
		log := log.NewLoggerWithWriter("debug", io.MultiWriter(os.Stdout, logFile))
		imgStore := local.NewImageStore(dir, false, false, log, monitoring.NewNopMetricServer(), nil, nil, nil, nil)

		srcStorageCtlr := ociutils.GetDefaultStoreController(dir, log)

		err := WriteImageToFileSystem(CreateRandomImage(), repoName, "0.0.1", srcStorageCtlr)
		So(err, ShouldBeNil)

		logs := func() string {
			data, err := os.ReadFile(logPath)
			So(err, ShouldBeNil)

			return string(data)
		}

		Convey("has nothing to scrub for the task of a generator's run", func() {
			So(os.RemoveAll(path.Join(dir, repoName)), ShouldBeNil)

			err := scrub.NewSweepTask(imgStore, repoName, log).DoWork(context.Background())
			So(err, ShouldBeNil)
			So(logs(), ShouldContainSubstring, "skipping scrub of "+path.Join(dir, repoName))
			So(logs(), ShouldNotContainSubstring, "failed to run scrub for")
		})

		Convey("is still reported outside a generator's run", func() {
			So(os.RemoveAll(path.Join(dir, repoName)), ShouldBeNil)

			err := scrub.RunScrubRepo(context.Background(), imgStore, repoName, log)
			So(err, ShouldNotBeNil)

			err = scrub.NewTask(imgStore, repoName, log).DoWork(context.Background())
			So(err, ShouldNotBeNil)
			So(logs(), ShouldContainSubstring, "failed to run scrub for "+path.Join(dir, repoName))
			So(logs(), ShouldNotContainSubstring, "skipping scrub of")
		})

		Convey("is still reported when only its index.json is gone", func() {
			So(os.Remove(path.Join(dir, repoName, "index.json")), ShouldBeNil)

			err := scrub.NewSweepTask(imgStore, repoName, log).DoWork(context.Background())
			So(err, ShouldNotBeNil)
			So(logs(), ShouldContainSubstring, "failed to run scrub for "+path.Join(dir, repoName))
			So(logs(), ShouldNotContainSubstring, "skipping scrub of")
		})
	})

	Convey("The task of a generator's run", t, func(c C) {
		logFile := test.MakeTempFile(t, "zot-log.txt")
		logPath := logFile.Name()

		log := log.NewLoggerWithWriter("debug", io.MultiWriter(os.Stdout, logFile))
		missing := errclass.Wrap(zerr.ErrRepoNotFound, errclass.MarkMissing(os.ErrNotExist))
		validations := 0

		Convey("still reports a repository which loses its index.json while it is checked", func() {
			imgStore := mocks.MockedImageStore{
				ValidateRepoFn: func(name string) (bool, error) {
					validations++

					// the layout is whole when the check starts, the probe then finds it incomplete
					return validations == 1, nil
				},
				GetIndexContentFn: func(repo string) ([]byte, error) {
					return []byte{}, missing
				},
			}

			err := scrub.NewSweepTask(imgStore, repoName, log).DoWork(context.Background())
			So(err, ShouldEqual, missing)
			So(validations, ShouldEqual, 2)
		})

		Convey("still reports a deleted repository when storage fails to say that it is gone", func() {
			imgStore := mocks.MockedImageStore{
				ValidateRepoFn: func(name string) (bool, error) {
					validations++

					if validations == 1 {
						return false, missing
					}

					return false, errclass.MarkTransient(os.ErrDeadlineExceeded)
				},
			}

			err := scrub.NewSweepTask(imgStore, repoName, log).DoWork(context.Background())
			So(err, ShouldEqual, missing)
			So(validations, ShouldEqual, 2)
		})

		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)
		So(string(data), ShouldContainSubstring, "failed to run scrub for "+repoName)
		So(string(data), ShouldNotContainSubstring, "skipping scrub of")
	})
}
