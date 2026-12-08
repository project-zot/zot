package constants

import (
	"context"

	godigest "github.com/opencontainers/go-digest"
)

type uploadDigestKey struct{}

// WithUploadDigest returns ctx carrying the digest the client declared for a
// monolithic blob PUT, so the image store can write the blob straight to its
// final path.
func WithUploadDigest(ctx context.Context, digest godigest.Digest) context.Context {
	return context.WithValue(ctx, uploadDigestKey{}, digest)
}

// UploadDigest returns the digest set by WithUploadDigest.
func UploadDigest(ctx context.Context) (godigest.Digest, bool) {
	digest, ok := ctx.Value(uploadDigestKey{}).(godigest.Digest)

	return digest, ok && digest != ""
}
