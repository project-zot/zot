//go:build scrub

package scrub

import (
	"context"
	"fmt"
	"path"

	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage"
	storageCommon "zotregistry.dev/zot/v2/pkg/storage/common"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// RunScrubRepo runs the scrub extension for a repository.
func RunScrubRepo(ctx context.Context, imgStore storageTypes.ImageStore, repo string, log log.Logger) error {
	return runScrubRepo(ctx, imgStore, repo, log, false)
}

// runScrubRepo is RunScrubRepo. With skipDeleted, a repository whose directory no longer exists
// is skipped instead of being reported as a failed scrub: the generator lists repositories ahead
// of handing out their tasks, and one of them can be deleted before its task runs.
func runScrubRepo(ctx context.Context, imgStore storageTypes.ImageStore, repo string, log log.Logger,
	skipDeleted bool,
) error {
	execMsg := "executing scrub to check manifest/blob integrity for " + path.Join(imgStore.RootDir(), repo)
	log.Info().Msg(execMsg)

	results, err := storage.CheckRepo(ctx, repo, imgStore)
	if skipDeleted && errclass.IsStorageObjectMissing(err) && storageCommon.IsRepoDirMissing(imgStore, repo) {
		log.Info().Msg("skipping scrub of " + path.Join(imgStore.RootDir(), repo) + ", the repository no longer exists")

		return nil
	}

	if err != nil {
		errMessage := "failed to run scrub for " + path.Join(imgStore.RootDir(), repo)
		log.Error().Err(err).Msg(errMessage)
		log.Info().Msg("scrub unsuccessfully completed for " + path.Join(imgStore.RootDir(), repo))

		return err
	}

	for _, result := range results {
		if result.Status == "ok" {
			log.Info().
				Str("image", result.ImageName).
				Str("tag", result.Tag).
				Str("status", result.Status).
				Str("component", "scrub").
				Msg("blobs/manifest ok")
		} else {
			log.Warn().
				Str("image", result.ImageName).
				Str("tag", result.Tag).
				Str("status", result.Status).
				Str("affected blob", result.AffectedBlob).
				Str("error", result.Error).
				Str("component", "scrub").
				Msg("blobs/manifest affected")
		}
	}

	log.Info().Msg("scrub successfully completed for " + path.Join(imgStore.RootDir(), repo))

	return nil
}

type Task struct {
	imgStore storageTypes.ImageStore
	repo     string
	log      log.Logger
	// skipDeleted is set on the tasks of a generator's run, see runScrubRepo.
	skipDeleted bool
}

func NewTask(imgStore storageTypes.ImageStore, repo string, log log.Logger) *Task {
	return &Task{imgStore: imgStore, repo: repo, log: log}
}

// NewSweepTask returns the task of a repository listed by the scrub sweep generator.
func NewSweepTask(imgStore storageTypes.ImageStore, repo string, log log.Logger) *Task {
	task := NewTask(imgStore, repo, log)
	task.skipDeleted = true

	return task
}

func (scrubT *Task) DoWork(ctx context.Context) error {
	return runScrubRepo(ctx, scrubT.imgStore, scrubT.repo, scrubT.log, scrubT.skipDeleted) //nolint: contextcheck
}

func (scrubT *Task) String() string {
	return fmt.Sprintf("{taskGenerator: \"%s\", repo: \"%s\"}",
		"image scrub", // description of generator's task purpose
		scrubT.repo)
}

func (scrubT *Task) Name() string {
	return "ScrubTask"
}
