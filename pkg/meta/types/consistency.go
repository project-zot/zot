package types

import "context"

type consistentReadKey struct{}

// WithConsistentRead returns a context whose MetaDB reads return the latest committed state. Use it
// for a read that decides how to change MetaDB. BoltDB and Redis reads always do; DynamoDB reads are
// otherwise eventually consistent and can miss a write that just completed.
func WithConsistentRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, consistentReadKey{}, true)
}

// ConsistentReadRequested reports whether ctx was returned by WithConsistentRead.
func ConsistentReadRequested(ctx context.Context) bool {
	requested, _ := ctx.Value(consistentReadKey{}).(bool)

	return requested
}
