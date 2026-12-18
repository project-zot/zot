//go:build scrub

package extensions

import (
	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/scrub"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/scheduler"
	"zotregistry.dev/zot/v2/pkg/storage"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// EnableScrubExtension enables scrub extension.
func EnableScrubExtension(config *config.Config, log log.Logger, storeController storage.StoreController,
	sch *scheduler.Scheduler,
) {
	// Get extensions config safely
	extensionsConfig := config.CopyExtensionsConfig()
	if extensionsConfig.IsScrubEnabled() {
		scrubInterval := extensionsConfig.GetScrubInterval()

		generator := &taskGenerator{
			imgStore: storeController.DefaultStore,
			log:      log,
		}

		sch.SubmitGenerator(generator, scrubInterval, scheduler.LowPriority)

		// Get storage config safely
		storageConfig := config.CopyStorageConfig()
		if storageConfig.SubPaths != nil {
			for route := range storageConfig.SubPaths {
				generator := &taskGenerator{
					imgStore: storeController.SubStore[route],
					log:      log,
				}

				sch.SubmitGenerator(generator, scrubInterval, scheduler.LowPriority)
			}
		}
	} else {
		log.Info().Msg("scrub config not provided, skipping scrub")
	}
}

type taskGenerator struct {
	imgStore storageTypes.ImageStore
	log      log.Logger
	// repos are the repositories from the latest listing that this run has not handed out yet.
	repos []string
	// processedRepos tracks repositories already handed out during this run so later walks only
	// append newly created repositories and stop once a walk adds none.
	processedRepos map[string]struct{}
	done           bool
}

func (gen *taskGenerator) Name() string {
	return "ScrubGenerator"
}

func (gen *taskGenerator) Next() (scheduler.Task, error) {
	if len(gen.repos) == 0 {
		repos, err := gen.imgStore.GetRepositories()
		if err != nil {
			return nil, err
		}

		for _, repo := range repos {
			if _, ok := gen.processedRepos[repo]; !ok {
				gen.repos = append(gen.repos, repo)
			}
		}

		if len(gen.repos) == 0 {
			gen.done = true

			return nil, nil //nolint:nilnil
		}
	}

	repo := gen.repos[0]
	gen.repos = gen.repos[1:]

	if gen.processedRepos == nil {
		gen.processedRepos = make(map[string]struct{})
	}

	gen.processedRepos[repo] = struct{}{}

	return scrub.NewSweepTask(gen.imgStore, repo, gen.log), nil
}

func (gen *taskGenerator) IsDone() bool {
	return gen.done
}

func (gen *taskGenerator) IsReady() bool {
	return true
}

func (gen *taskGenerator) Reset() {
	gen.repos = nil
	gen.processedRepos = nil
	gen.done = false
}
