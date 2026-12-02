package meta

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	mdynamodb "zotregistry.dev/zot/v2/pkg/meta/dynamodb"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	stypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

var (
	errStorageParsePanic      = errors.New("storage parse panicked")
	errStorageParseIncomplete = errors.New("storage parse incomplete")
)

// StorageParseStatus reports the state of the startup storage->metaDB parse.
// With storage.metaDBStartupParse: background the parse runs after Init
// returns, and consumers whose decisions depend on a fully populated metaDB
// (tag and keepUntagged retention) consult Ready before acting.
//
// A nil *StorageParseStatus is a finished, successful parse.
type StorageParseStatus struct {
	done  chan struct{}
	ready atomic.Bool
	err   error // written before done is closed
}

func newStorageParseStatus() *StorageParseStatus {
	return &StorageParseStatus{done: make(chan struct{})}
}

// CompletedStorageParseStatus returns a status for a parse that already
// finished successfully (the blocking startup path).
func CompletedStorageParseStatus() *StorageParseStatus {
	status := newStorageParseStatus()
	status.finish(nil)

	return status
}

func (s *StorageParseStatus) finish(err error) {
	s.err = err
	s.ready.Store(err == nil)
	close(s.done)
}

// Ready reports whether the parse finished without error, so the metaDB holds
// every repo found in storage. It stays false after a failed or cancelled
// parse: retention keeps holding until a restart reparses.
func (s *StorageParseStatus) Ready() bool {
	if s == nil {
		return true
	}

	return s.ready.Load()
}

// Done is closed once the parse has finished, successfully or not.
func (s *StorageParseStatus) Done() <-chan struct{} {
	if s == nil {
		closed := make(chan struct{})
		close(closed)

		return closed
	}

	return s.done
}

// Err returns the parse error once Done is closed (nil while running).
func (s *StorageParseStatus) Err() error {
	if s == nil {
		return nil
	}

	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// StartBackgroundParseStorage runs MaybeParseStorage in a goroutine, so the
// caller can start serving while a large store (hours to walk on remote
// storage) is still being parsed into the metaDB. Pushes, deletes and pulls run
// concurrently with the walk; parseOptions.background documents what the walk
// does differently to stay correct around them.
//
// Cancelling ctx stops the walk between repos; wait on Done before closing the
// metaDB. The fast-restart stamp is written only after a complete walk, as in
// the blocking path. A panic in the walk is recovered and reported as an error,
// and so is a walk with failed or partial repos, so Ready stays false and
// retention stays held until a restart reparses.
func StartBackgroundParseStorage(ctx context.Context, metaDB mTypes.MetaDB, storeController stypes.StoreController,
	fastRestart bool, fastRestartStamp string, log log.Logger, metrics monitoring.MetricServer,
) *StorageParseStatus {
	status := newStorageParseStatus()

	setMetaParseProgress(metrics, false, 0, 0, 0)

	go func() {
		started := time.Now()

		var err error

		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%w: %v", errStorageParsePanic, r)
			}

			if err != nil {
				log.Error().Err(err).Str("component", "metadb").Dur("elapsed", time.Since(started)).
					Msg("background storage parse failed; tag and untagged retention stay held until restart")
			} else {
				log.Info().Str("component", "metadb").Dur("elapsed", time.Since(started)).
					Msg("background storage parse complete; retention enabled")
			}

			status.finish(err)
		}()

		log.Info().Str("component", "metadb").
			Msg("starting background storage parse; tag and untagged retention are held until it completes")

		err = maybeParseStorage(ctx, metaDB, storeController, fastRestart, fastRestartStamp, log, metrics,
			parseOptions{background: true, repairSettle: repairSettleFor(metaDB)})
	}()

	return status
}

// repairSettleFor returns how long the background walk waits before verifying a
// repo's tags: repairTagsSettle on DynamoDB, whose RepoMeta read-modify-writes
// are not serialized, and zero on BoltDB and Redis, which serialize them.
func repairSettleFor(metaDB mTypes.MetaDB) time.Duration {
	if _, ok := metaDB.(*mdynamodb.DynamoDB); ok {
		return repairTagsSettle
	}

	return 0
}

// parseProgressEvery bounds how often per-repo progress is pushed to the
// metrics server.
const parseProgressEvery = 25

// parseProgress publishes zot_meta_parse_progress while a storage walk runs.
type parseProgress struct {
	metrics monitoring.MetricServer
	total   int64

	mu        sync.Mutex
	processed int64
	failed    int64
}

func newParseProgress(metrics monitoring.MetricServer, total int) *parseProgress {
	progress := &parseProgress{metrics: metrics, total: int64(total)}
	setMetaParseProgress(metrics, false, progress.total, 0, 0)

	return progress
}

func (p *parseProgress) repoDone(failed bool) {
	p.mu.Lock()
	p.processed++

	if failed {
		p.failed++
	}

	processed, failedRepos := p.processed, p.failed
	p.mu.Unlock()

	if processed%parseProgressEvery == 0 || processed == p.total {
		setMetaParseProgress(p.metrics, false, p.total, processed, failedRepos)
	}
}

func (p *parseProgress) finish() {
	p.mu.Lock()
	processed, failed := p.processed, p.failed
	p.mu.Unlock()

	setMetaParseProgress(p.metrics, true, p.total, processed, failed)
}

func setMetaParseProgress(metrics monitoring.MetricServer, complete bool, total, processed, failed int64) {
	if metrics == nil {
		return
	}

	var completeValue int64
	if complete {
		completeValue = 1
	}

	monitoring.SetMetaParseProgress(metrics, completeValue, total, processed, failed)
}

func setMetaParseComplete(metrics monitoring.MetricServer) {
	if metrics == nil {
		return
	}

	monitoring.SetMetaParseComplete(metrics)
}
