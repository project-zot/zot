package api_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	test "zotregistry.dev/zot/v2/pkg/test/common"
)

// These tests verify the TLS key exchanges, cipher suites and protocol versions that the zot
// server negotiates. Expectations depend on whether the test binary runs in FIPS 140-3 mode,
// so the suite is meant to be run both with and without GODEBUG=fips140=on.
// Note that in FIPS mode the Go test client is subject to the same crypto/tls restrictions,
// the blackbox tests (test/blackbox/fips140_tls*.bats) verify server-side rejection with
// unrestricted clients.

type tlsKeyExchangeCase struct {
	curve       tls.CurveID
	tls12       bool // usable for TLS 1.2 ECDHE (classical curves only)
	allowedFIPS bool
	defaultOnGo bool // enabled in Go's default server curve preferences
}

func tlsKeyExchangeCases() []tlsKeyExchangeCase {
	return []tlsKeyExchangeCase{
		{curve: tls.X25519MLKEM768, allowedFIPS: true, defaultOnGo: true},
		{curve: tls.SecP256r1MLKEM768, allowedFIPS: true, defaultOnGo: true},
		{curve: tls.SecP384r1MLKEM1024, allowedFIPS: true, defaultOnGo: true},
		{curve: tls.MLKEM1024, allowedFIPS: true, defaultOnGo: false},
		{curve: tls.X25519, tls12: true, allowedFIPS: false, defaultOnGo: true},
		{curve: tls.CurveP256, tls12: true, allowedFIPS: true, defaultOnGo: true},
		{curve: tls.CurveP384, tls12: true, allowedFIPS: true, defaultOnGo: true},
		{curve: tls.CurveP521, tls12: true, allowedFIPS: true, defaultOnGo: true},
	}
}

type tlsCipherCase struct {
	id          uint16
	ecdsa       bool // requires an ECDSA (otherwise RSA) server certificate
	allowedZot  bool // part of zot's configured TLS 1.2 cipher suite list
	allowedFIPS bool
}

func tls12CipherCases() []tlsCipherCase {
	return []tlsCipherCase{
		{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ecdsa: true, allowedZot: true, allowedFIPS: true},
		{id: tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, ecdsa: true, allowedZot: true, allowedFIPS: true},
		{id: tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, ecdsa: true, allowedZot: true, allowedFIPS: false},
		{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, ecdsa: true},
		{id: tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, ecdsa: true},
		{id: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, allowedZot: true, allowedFIPS: true},
		{id: tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, allowedZot: true, allowedFIPS: true},
		{id: tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, allowedZot: true, allowedFIPS: false},
		{id: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		{id: tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA},
		{id: tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		{id: tls.TLS_RSA_WITH_AES_256_GCM_SHA384},
		{id: tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
}

// TLS 1.3 cipher suites are not configurable in Go, so the client cannot restrict its offer.
// Instead the negotiated suite is checked against the expected set.
func tls13CipherSuites() map[uint16]bool {
	return map[uint16]bool{ // value: allowed in FIPS mode
		tls.TLS_AES_128_GCM_SHA256:       true,
		tls.TLS_AES_256_GCM_SHA384:       true,
		tls.TLS_CHACHA20_POLY1305_SHA256: false,
	}
}

func writeTestServerCert(t *testing.T, dir, name string, useECDSA bool) (string, string) {
	t.Helper()

	var (
		signer crypto.Signer
		err    error
	)

	if useECDSA {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	}

	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	require.NoError(t, err)

	certPath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")

	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	return certPath, keyPath
}

func startTLSTestController(t *testing.T, useECDSA bool) string {
	t.Helper()

	certPath, keyPath := writeTestServerCert(t, t.TempDir(), "server", useECDSA)

	conf := config.New()
	conf.HTTP.Address = "127.0.0.1"
	conf.HTTP.Port = "0"
	conf.HTTP.TLS = &config.TLSConfig{Cert: certPath, Key: keyPath}

	conf.Storage.RootDirectory = t.TempDir()

	ctlr := api.NewController(conf)
	cm := test.NewControllerManager(ctlr)
	cm.StartAndWait()
	t.Cleanup(cm.StopServer)

	return net.JoinHostPort("127.0.0.1", strconv.Itoa(cm.Port()))
}

func tlsHandshake(addr string, clientConf *tls.Config) (tls.ConnectionState, error) {
	clientConf.InsecureSkipVerify = true //nolint:gosec // self-signed test certificate

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    clientConf,
	}

	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, fmt.Errorf("unexpected connection type %T", conn) //nolint:err113
	}

	return tlsConn.ConnectionState(), nil
}

func TestTLSServerKeyExchanges(t *testing.T) {
	fipsMode := fips140.Enabled()
	addr := startTLSTestController(t, false)

	for _, testCase := range tlsKeyExchangeCases() {
		expected := testCase.defaultOnGo && (!fipsMode || testCase.allowedFIPS)

		t.Run("TLS1.3/"+testCase.curve.String(), func(t *testing.T) {
			state, err := tlsHandshake(addr, &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{testCase.curve},
			})
			if !expected {
				require.Error(t, err, "fips=%v", fipsMode)

				return
			}

			require.NoError(t, err, "fips=%v", fipsMode)
			require.Equal(t, uint16(tls.VersionTLS13), state.Version)
			require.Equal(t, testCase.curve, state.CurveID)
		})

		t.Run("TLS1.2/"+testCase.curve.String(), func(t *testing.T) {
			state, err := tlsHandshake(addr, &tls.Config{ //nolint:gosec // intentionally probing TLS 1.2
				MinVersion:       tls.VersionTLS12,
				MaxVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{testCase.curve},
			})
			if !expected || !testCase.tls12 {
				require.Error(t, err, "fips=%v", fipsMode)

				return
			}

			require.NoError(t, err, "fips=%v", fipsMode)
			require.Equal(t, uint16(tls.VersionTLS12), state.Version)
			require.Equal(t, testCase.curve, state.CurveID)
		})
	}

	t.Run("default client negotiates hybrid post-quantum key exchange", func(t *testing.T) {
		state, err := tlsHandshake(addr, &tls.Config{MinVersion: tls.VersionTLS12})
		require.NoError(t, err)
		require.Equal(t, uint16(tls.VersionTLS13), state.Version)
		require.Equal(t, tls.X25519MLKEM768, state.CurveID)
	})
}

func TestTLSServerCipherSuites(t *testing.T) {
	fipsMode := fips140.Enabled()
	addrs := map[bool]string{
		false: startTLSTestController(t, false),
		true:  startTLSTestController(t, true),
	}

	for _, testCase := range tls12CipherCases() {
		expected := testCase.allowedZot && (!fipsMode || testCase.allowedFIPS)

		t.Run("TLS1.2/"+tls.CipherSuiteName(testCase.id), func(t *testing.T) {
			state, err := tlsHandshake(addrs[testCase.ecdsa], &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{testCase.id}, //nolint:gosec // intentionally probing weak cipher suites
			})
			if !expected {
				require.Error(t, err, "fips=%v", fipsMode)

				return
			}

			require.NoError(t, err, "fips=%v", fipsMode)
			require.Equal(t, testCase.id, state.CipherSuite)
		})
	}

	for _, useECDSA := range []bool{false, true} {
		t.Run(fmt.Sprintf("TLS1.3/ecdsa=%v", useECDSA), func(t *testing.T) {
			state, err := tlsHandshake(addrs[useECDSA], &tls.Config{MinVersion: tls.VersionTLS13})
			require.NoError(t, err)

			allowedFIPS, known := tls13CipherSuites()[state.CipherSuite]
			require.True(t, known, "unexpected TLS 1.3 cipher suite %s", tls.CipherSuiteName(state.CipherSuite))

			if fipsMode {
				require.True(t, allowedFIPS, "non-FIPS TLS 1.3 cipher suite %s negotiated in FIPS mode",
					tls.CipherSuiteName(state.CipherSuite))
			}
		})
	}
}

func TestTLSServerProtocolVersions(t *testing.T) {
	addr := startTLSTestController(t, false)

	for _, testCase := range []struct {
		version  uint16
		expected bool
	}{
		{tls.VersionTLS10, false},
		{tls.VersionTLS11, false},
		{tls.VersionTLS12, true},
		{tls.VersionTLS13, true},
	} {
		t.Run(tls.VersionName(testCase.version), func(t *testing.T) {
			state, err := tlsHandshake(addr, &tls.Config{
				MinVersion: testCase.version, //nolint:gosec // intentionally probing legacy versions
				MaxVersion: testCase.version,
			})
			if !testCase.expected {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			require.Equal(t, testCase.version, state.Version)
		})
	}
}
