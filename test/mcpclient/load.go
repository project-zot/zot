package main

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

var errTooManyFailures = errors.New("error rate exceeds the allowed maximum")

// loadOptions describes a load run: concurrency independent agents call the tools round-robin
// until requests calls were made or duration has passed.
type loadOptions struct {
	concurrency  int
	requests     int
	duration     time.Duration
	maxErrorRate float64
}

// LatencySummary holds latency percentiles in milliseconds.
type LatencySummary struct {
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

// LoadSummary is the result of a load run.
type LoadSummary struct {
	Concurrency       int            `json:"concurrency"`
	Requests          int            `json:"requests"`
	Succeeded         int            `json:"succeeded"`
	ToolErrors        int            `json:"toolErrors"`
	TransportErrors   int            `json:"transportErrors"`
	ConnectErrors     int            `json:"connectErrors"`
	ErrorRate         float64        `json:"errorRate"`
	DurationSeconds   float64        `json:"durationSeconds"`
	RequestsPerSecond float64        `json:"requestsPerSecond"`
	LatencyMs         LatencySummary `json:"latencyMs"`
}

// workerResult is what one worker measured.
type workerResult struct {
	latencies       []time.Duration
	toolErrors      int
	transportErrors int
	connectFailed   bool
}

func runLoad(ctx context.Context, conn connection, calls []toolCall, opts loadOptions) LoadSummary {
	if opts.duration > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, opts.duration)
		defer cancel()
	}

	var (
		next    atomic.Int64
		results = make([]workerResult, opts.concurrency)
		wg      sync.WaitGroup
	)

	// claim hands out the index of the next call, or false when the run is over.
	claim := func() (int, bool) {
		index := int(next.Add(1) - 1)
		if ctx.Err() != nil || (opts.duration == 0 && index >= opts.requests) {
			return 0, false
		}

		return index, true
	}

	start := time.Now()

	for worker := range opts.concurrency {
		wg.Go(func() {
			results[worker] = runWorker(ctx, conn, calls, claim)
		})
	}

	wg.Wait()

	return summarize(results, opts.concurrency, time.Since(start))
}

func runWorker(ctx context.Context, conn connection, calls []toolCall, claim func() (int, bool)) workerResult {
	result := workerResult{}

	session, err := conn.connect(ctx)
	if err != nil {
		result.connectFailed = true

		return result
	}

	defer session.Close()

	for {
		index, ok := claim()
		if !ok {
			return result
		}

		start := time.Now()
		_, err := callTool(ctx, session, calls[index%len(calls)])

		switch {
		case err == nil:
			result.latencies = append(result.latencies, time.Since(start))
		case errors.Is(err, errToolFailed):
			result.toolErrors++
		case ctx.Err() != nil:
			// The run ended while the call was in flight; it is not counted.
			return result
		default:
			result.transportErrors++
		}
	}
}

func summarize(results []workerResult, concurrency int, elapsed time.Duration) LoadSummary {
	summary := LoadSummary{Concurrency: concurrency, DurationSeconds: elapsed.Seconds()}
	latencies := []time.Duration{}

	for _, result := range results {
		latencies = append(latencies, result.latencies...)
		summary.ToolErrors += result.toolErrors
		summary.TransportErrors += result.transportErrors

		if result.connectFailed {
			summary.ConnectErrors++
		}
	}

	summary.Succeeded = len(latencies)
	summary.Requests = summary.Succeeded + summary.ToolErrors + summary.TransportErrors

	if summary.Requests > 0 {
		summary.ErrorRate = float64(summary.ToolErrors+summary.TransportErrors) / float64(summary.Requests)
	}

	if elapsed > 0 {
		summary.RequestsPerSecond = float64(summary.Requests) / elapsed.Seconds()
	}

	slices.Sort(latencies)

	summary.LatencyMs = LatencySummary{
		P50: percentile(latencies, 50),
		P90: percentile(latencies, 90),
		P99: percentile(latencies, 99),
		Max: percentile(latencies, 100),
	}

	return summary
}

// failed reports whether a run missed its error budget. Agents that could not connect count as
// a failed run, since they never sent their share of the load.
func (summary LoadSummary) failed(maxErrorRate float64) bool {
	return summary.ConnectErrors > 0 || summary.Requests == 0 || summary.ErrorRate > maxErrorRate
}

// percentile returns the nearest-rank percentile of sorted latencies, in milliseconds.
func percentile(sorted []time.Duration, rank float64) float64 {
	if len(sorted) == 0 {
		return 0
	}

	index := max(int(math.Ceil(rank/100*float64(len(sorted))))-1, 0)

	return float64(sorted[index].Microseconds()) / 1000
}
