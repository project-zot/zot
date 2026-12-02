package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
	"zotregistry.dev/zot/v2/pkg/test/mocks"
)

// BenchmarkBackgroundParseReaderStall measures what the store lock costs the
// requests an instance serves while the background walk parses a repo.
//
// Each iteration parses one repo of benchManifests tagged images whose metaDB
// writes each take benchMetaDBWrite (a stand-in for DynamoDB latency on a large
// RepoMeta). Meanwhile, on a store with the real store's lock (a sync.RWMutex,
// which blocks new readers once a writer is waiting):
//   - a writer (a push, a sync) takes the write lock every benchWriterEvery and
//     holds it briefly;
//   - a reader (a manifest HEAD or blob GET) takes the read lock every
//     benchReaderEvery and records how long it waited.
//
// Two lock disciplines are compared on the same repo:
//   - whole-repo-lock: the read lock held across the whole repo parse, metaDB
//     writes included (parseRepoHoldingReadLock, still the fallback for a repo
//     that keeps changing);
//   - per-read-lock: parseRepoWith in background mode.
//
// repairSettle is zero here. With the DynamoDB default (repairTagsSettle) the
// whole-repo-lock variant also holds the lock across that wait.
//
// Reported metrics, per parse: reader-wait-p50-ms, reader-wait-p99-ms,
// reader-wait-max-ms (how long a request queued for the lock),
// writer-wait-max-ms and parse-ms.
func BenchmarkBackgroundParseReaderStall(b *testing.B) {
	for _, writeLatency := range []time.Duration{2 * time.Millisecond, 10 * time.Millisecond} {
		for _, mode := range []string{"whole-repo-lock", "per-read-lock"} {
			b.Run(fmt.Sprintf("%s/metadb-write=%s", mode, writeLatency), func(b *testing.B) {
				benchBackgroundParseReaderStall(b, mode, writeLatency)
			})
		}
	}
}

const (
	benchManifests   = 20
	benchWriterEvery = 5 * time.Millisecond
	benchWriterHold  = 200 * time.Microsecond
	benchReaderEvery = time.Millisecond
)

func benchBackgroundParseReaderStall(b *testing.B, mode string, writeLatency time.Duration) {
	b.Helper()

	store := benchStallStore(b)

	var recorder tagRecorder

	metaDB := mocks.MetaDBMock{
		GetRepoMetaFn: recorder.get,
		SetRepoReferenceFn: func(_ context.Context, _, reference string, imageMeta mTypes.ImageMeta) error {
			time.Sleep(writeLatency)
			recorder.set(reference, imageMeta)

			return nil
		},
	}

	logger := log.NewLogger("error", "")
	opts := parseOptions{background: true}

	var readerWaits, writerWaits, parses []time.Duration

	for b.Loop() {
		stop := make(chan struct{})

		var (
			waitGroup sync.WaitGroup
			mu        sync.Mutex
		)

		record := func(dst *[]time.Duration, d time.Duration) {
			mu.Lock()
			*dst = append(*dst, d)
			mu.Unlock()
		}

		waitGroup.Add(2)

		go func() { // writer
			defer waitGroup.Done()

			for {
				select {
				case <-stop:
					return
				case <-time.After(benchWriterEvery):
				}

				start := time.Now()

				_ = store.WithRepoLock("repo", func() error {
					record(&writerWaits, time.Since(start))
					time.Sleep(benchWriterHold)

					return nil
				})
			}
		}()

		go func() { // reader
			defer waitGroup.Done()

			for {
				select {
				case <-stop:
					return
				case <-time.After(benchReaderEvery):
				}

				start := time.Now()

				_ = store.WithRepoReadLock("repo", func() error {
					record(&readerWaits, time.Since(start))

					return nil
				})
			}
		}()

		start := time.Now()

		var err error

		switch mode {
		case "whole-repo-lock":
			_, err = parseRepoHoldingReadLock(context.Background(), "repo", metaDB, store, logger, false, opts)
		default:
			_, err = parseRepoWith(context.Background(), "repo", metaDB, storage.StoreController{DefaultStore: store},
				logger, false, opts)
		}

		parses = append(parses, time.Since(start))

		close(stop)
		waitGroup.Wait()

		if err != nil {
			b.Fatal(err)
		}
	}

	b.ReportMetric(0, "ns/op") // wall time per parse is reported as parse-ms instead
	b.ReportMetric(benchPercentileMs(readerWaits, 50), "reader-wait-p50-ms")
	b.ReportMetric(benchPercentileMs(readerWaits, 99), "reader-wait-p99-ms")
	b.ReportMetric(benchPercentileMs(readerWaits, 100), "reader-wait-max-ms")
	b.ReportMetric(benchPercentileMs(writerWaits, 100), "writer-wait-max-ms")
	b.ReportMetric(benchPercentileMs(parses, 50), "parse-ms")
}

// benchStallStore is a repo of benchManifests tagged images on a store with the
// real store's lock.
func benchStallStore(b *testing.B) rwLockStore {
	b.Helper()

	blobs := map[godigest.Digest][]byte{}
	index := ispec.Index{MediaType: ispec.MediaTypeImageIndex}

	for i := range benchManifests {
		config := fmt.Appendf(nil, `{"architecture":"amd64","os":"linux","created":"2026-01-01T00:00:%02dZ"}`, i)
		configDigest := godigest.FromBytes(config)

		manifest := ispec.Manifest{
			MediaType: ispec.MediaTypeImageManifest,
			Config:    ispec.Descriptor{MediaType: ispec.MediaTypeImageConfig, Digest: configDigest},
		}
		manifest.SchemaVersion = 2

		manifestBlob, err := json.Marshal(manifest)
		if err != nil {
			b.Fatal(err)
		}

		digest := godigest.FromBytes(manifestBlob)
		blobs[digest] = manifestBlob
		blobs[configDigest] = config

		index.Manifests = append(index.Manifests, ispec.Descriptor{
			MediaType:   ispec.MediaTypeImageManifest,
			Digest:      digest,
			Size:        int64(len(manifestBlob)),
			Annotations: map[string]string{ispec.AnnotationRefName: fmt.Sprintf("v%d", i)},
		})
	}

	indexBlob, err := json.Marshal(index)
	if err != nil {
		b.Fatal(err)
	}

	return rwLockStore{
		MockedImageStore: mocks.MockedImageStore{
			StatIndexFn: func(string) (bool, int64, time.Time, error) {
				return true, 0, time.Now().Add(-time.Hour), nil
			},
			GetIndexContentFn: func(string) ([]byte, error) { return indexBlob, nil },
			GetBlobContentFn: func(_ string, digest godigest.Digest) ([]byte, error) {
				return blobs[digest], nil
			},
		},
		lock:         &sync.RWMutex{},
		once:         &sync.Once{},
		onFirstRLock: func() {},
	}
}

func benchPercentileMs(samples []time.Duration, percentile int) float64 {
	if len(samples) == 0 {
		return 0
	}

	sorted := slices.Clone(samples)
	slices.Sort(sorted)

	idx := (len(sorted) - 1) * percentile / 100

	return float64(sorted[idx].Microseconds()) / 1000
}
