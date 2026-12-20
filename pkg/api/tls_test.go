package api_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	test "zotregistry.dev/zot/v2/pkg/test/common"
)

func TestTLSX25519MLKEM768KeyExchange(t *testing.T) {
	_, serverCertPath, serverKeyPath, _, _, caCertPEM := setupTestCerts(t)

	caCertPool := x509.NewCertPool()
	require.True(t, caCertPool.AppendCertsFromPEM(caCertPEM))

	conf := config.New()
	conf.HTTP.Port = "0"
	conf.HTTP.TLS = &config.TLSConfig{
		Cert: serverCertPath,
		Key:  serverKeyPath,
	}
	conf.Storage.RootDirectory = t.TempDir()

	ctlr := api.NewController(conf)
	cm := test.NewControllerManager(ctlr)

	baseURL := cm.StartAndWait()
	defer cm.StopServer()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          caCertPool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			},
		},
	}

	resp, err := client.Get(baseURL + "/v2/")
	require.NoError(t, err)
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, resp.TLS)
	require.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)
}
