package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

func TestTLSCurvePreferences(t *testing.T) {
	nonFIPS := tlsCurvePreferences(false)
	if len(nonFIPS) == 0 || nonFIPS[0] != tls.X25519MLKEM768 {
		t.Fatalf("non-FIPS curve preferences should start with X25519MLKEM768, got %v", nonFIPS)
	}
	if !slices.Contains(nonFIPS, tls.X25519) {
		t.Fatalf("non-FIPS curve preferences should include X25519, got %v", nonFIPS)
	}

	fips := tlsCurvePreferences(true)
	if len(fips) == 0 || fips[0] != tls.SecP256r1MLKEM768 {
		t.Fatalf("FIPS curve preferences should start with SecP256r1MLKEM768, got %v", fips)
	}
	if slices.Contains(fips, tls.X25519MLKEM768) {
		t.Fatalf("FIPS curve preferences must not include X25519MLKEM768, got %v", fips)
	}
}

func TestTLSHandshakeWithHybridPQCurve(t *testing.T) {
	cert := selfSignedTestCertificate(t)
	serverConfig := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: tlsCurvePreferences(false),
		MinVersion:       tls.VersionTLS13,
	}
	clientConfig := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:         tls.VersionTLS13,
	}

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientConn.SetDeadline(deadline)
	_ = serverConn.SetDeadline(deadline)

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- tls.Server(serverConn, serverConfig).Handshake()
	}()

	if err := tls.Client(clientConn, clientConfig).Handshake(); err != nil {
		t.Fatalf("client handshake with X25519MLKEM768 failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}
}

func selfSignedTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
