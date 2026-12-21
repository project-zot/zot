package otlp

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	tlsutils "zotregistry.dev/zot/v2/pkg/test/tls"
)

// GRPCReceiver is a fake OTLP/gRPC collector that records the spans it receives.
type GRPCReceiver struct {
	coltracepb.UnimplementedTraceServiceServer

	addr string

	mu      sync.Mutex
	spans   []*tracepb.Span
	headers []metadata.MD
}

// NewGRPCTLSReceiver starts a gRPC receiver that serves TLS for 127.0.0.1. t.Cleanup stops it.
// It also returns the path of a PEM file with the CA certificate that signed the server certificate.
func NewGRPCTLSReceiver(t *testing.T) (*GRPCReceiver, string) {
	t.Helper()

	caCert, caKey, err := tlsutils.GenerateCACert()
	mustSucceed(t, err, "generating the receiver CA certificate")

	serverCert, serverKey, err := tlsutils.GenerateServerCert(caCert, caKey,
		&tlsutils.CertificateOptions{Hostname: "127.0.0.1"})
	mustSucceed(t, err, "generating the receiver server certificate")

	pair, err := tls.X509KeyPair(serverCert, serverKey)
	mustSucceed(t, err, "loading the receiver server certificate")

	caPath := filepath.Join(t.TempDir(), "otlp-grpc-ca.pem")
	mustSucceed(t, os.WriteFile(caPath, caCert, 0o600), "writing the receiver CA certificate")

	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})

	return NewGRPCReceiver(t, grpc.Creds(creds)), caPath
}

// NewGRPCReceiver starts a gRPC receiver with the server options. Without options it serves plaintext.
// t.Cleanup stops it.
func NewGRPCReceiver(t *testing.T, opts ...grpc.ServerOption) *GRPCReceiver {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	mustSucceed(t, err, "listening for the gRPC receiver")

	recv := &GRPCReceiver{addr: listener.Addr().String()}
	server := grpc.NewServer(opts...)
	coltracepb.RegisterTraceServiceServer(server, recv)

	go func() { _ = server.Serve(listener) }()

	t.Cleanup(server.Stop)

	return recv
}

// Addr returns the host:port of the receiver.
func (r *GRPCReceiver) Addr() string {
	return r.addr
}

// Export records the spans of an export request.
func (r *GRPCReceiver) Export(
	ctx context.Context, req *coltracepb.ExportTraceServiceRequest,
) (*coltracepb.ExportTraceServiceResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if md, ok := metadata.FromIncomingContext(ctx); ok {
		r.headers = append(r.headers, md)
	}

	for _, rs := range req.GetResourceSpans() {
		for _, ss := range rs.GetScopeSpans() {
			r.spans = append(r.spans, ss.GetSpans()...)
		}
	}

	return &coltracepb.ExportTraceServiceResponse{}, nil
}

// SpanNames returns the names of all received spans.
func (r *GRPCReceiver) SpanNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	names := make([]string, 0, len(r.spans))
	for _, span := range r.spans {
		names = append(names, span.GetName())
	}

	return names
}

// Headers returns the gRPC metadata of every received export request.
func (r *GRPCReceiver) Headers() []metadata.MD {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]metadata.MD(nil), r.headers...)
}
