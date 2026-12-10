package server_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/smartystreets/goconvey/convey"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	cli "zotregistry.dev/zot/v2/pkg/cli/server"
	syncconf "zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	. "zotregistry.dev/zot/v2/pkg/test/common"
	tlsutils "zotregistry.dev/zot/v2/pkg/test/tls"
)

// checkAuthLogEntry checks if a log entry with the given message has the expected enabled value.
func checkAuthLogEntry(logData []byte, message string, expectedEnabled bool) bool {
	//nolint:modernize // strings.Split is compatible with older Go versions
	for _, line := range strings.Split(string(logData), "\n") {
		if line == "" {
			continue
		}

		var logEntry map[string]any
		if err := json.Unmarshal([]byte(line), &logEntry); err != nil {
			continue
		}

		if msg, ok := logEntry["message"].(string); ok && msg == message {
			if enabled, ok := logEntry["enabled"].(bool); ok {
				return enabled == expectedEnabled
			}
		}
	}

	return false
}

// verifyAuthenticationLogs verifies that all authentication method log messages are present
// and that each method has the expected enabled status.
// expectedAuth maps authentication method names to their expected enabled status (true/false).
func verifyAuthenticationLogs(data []byte, expectedAuth map[string]bool) {
	authMethods := []string{
		"jwt bearer authentication",
		"oidc bearer authentication",
		"basic authentication (htpasswd)",
		"basic authentication (LDAP)",
		"basic authentication (API key)",
		"OpenID authentication",
		"mutual TLS authentication",
	}

	// Verify all authentication method messages are present
	for _, method := range authMethods {
		So(string(data), ShouldContainSubstring, method)
	}

	// Verify each authentication method has the expected enabled status
	for method, expectedEnabled := range expectedAuth {
		So(checkAuthLogEntry(data, method, expectedEnabled), ShouldBeTrue)
	}
}

func TestServerUsage(t *testing.T) {
	oldArgs := os.Args

	defer func() { os.Args = oldArgs }()

	Convey("Test usage", t, func(c C) {
		os.Args = []string{"cli_test", "help"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test version", t, func(c C) {
		os.Args = []string{"cli_test", "--version"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})
}

func TestLoadConfigurationDecodesPolicyConditions(t *testing.T) {
	Convey("conditions on accessControl policy decode into []Condition", t, func() {
		htpasswdPath := MakeHtpasswdFileFromString(t, "alice:$2y$05$ajq8Q7fbtFRQvPndnct8OuRu7n6BDpRYHvz7dNH0G9z2j5XbB7yIm")
		content := fmt.Sprintf(`{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {
				"address": "127.0.0.1",
				"port": "8080",
				"auth": {"htpasswd": {"path": %q}},
				"accessControl": {
					"repositories": {
						"**": {
							"policies": [
								{
									"users": ["alice"],
									"actions": ["read"],
									"conditions": [
										{
											"expression": "req.time < timestamp(\"2099-12-31T23:59:59Z\")",
											"message": "access expired"
										},
										{
											"expression": "req.repository.startsWith(\"prod/\")",
											"message": "only prod/* allowed"
										}
									]
								},
								{
									"users": ["bob"],
									"actions": ["read"]
								}
							]
						}
					}
				}
			}
		}`, htpasswdPath)

		tmpfile := MakeTempFileWithContent(t, "zot-policy-conditions.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldBeNil)

		policies := cfg.HTTP.AccessControl.Repositories["**"].Policies
		So(policies, ShouldHaveLength, 2)
		So(policies[0].Conditions, ShouldHaveLength, 2)
		So(policies[0].Conditions[0].Expression, ShouldEqual,
			`req.time < timestamp("2099-12-31T23:59:59Z")`)
		So(policies[0].Conditions[0].Message, ShouldEqual, "access expired")
		So(policies[0].Conditions[1].Expression, ShouldEqual, `req.repository.startsWith("prod/")`)
		So(policies[0].Conditions[1].Message, ShouldEqual, "only prod/* allowed")
		So(policies[1].Conditions, ShouldBeEmpty)
	})

	Convey("malformed condition expression fails config load", t, func() {
		htpasswdPath := MakeHtpasswdFileFromString(t, "alice:$2y$05$ajq8Q7fbtFRQvPndnct8OuRu7n6BDpRYHvz7dNH0G9z2j5XbB7yIm")
		content := fmt.Sprintf(`{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {
				"address": "127.0.0.1",
				"port": "8080",
				"auth": {"htpasswd": {"path": %q}},
				"accessControl": {
					"repositories": {
						"**": {
							"policies": [
								{
									"users": ["alice"],
									"actions": ["read"],
									"conditions": [
										{"expression": "this is not valid CEL", "message": "broken"}
									]
								}
							]
						}
					}
				}
			}
		}`, htpasswdPath)

		tmpfile := MakeTempFileWithContent(t, "zot-policy-conditions-bad.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
	})
}

func TestLoadConfigurationSyncCredentialHelper(t *testing.T) {
	Convey("the generic oauth2CredentialHelper dictionary loads and decodes", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"tokenURL": "https://idp.example.com/token",
								"signingFile": "/run/secrets/signing-config.json",
								"grantType": "urn:ietf:params:oauth:grant-type:jwt-bearer",
								"clientID": "zot-sync",
								"clientSecretFile": "/etc/zot/secret",
								"scopes": ["repository:pull"]
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2.json", content)
		cfg := config.New()

		// UnmarshalExact rejects unknown keys; the nested helper keys must be
		// absorbed by the generic dictionary rather than flagged as unused.
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldBeNil)

		registries := cfg.Extensions.Sync.Registries
		So(registries, ShouldHaveLength, 1)
		So(registries[0].CredentialHelper, ShouldEqual, "oauth2")
		So(registries[0].Oauth2CredentialHelper, ShouldNotBeEmpty)

		oauth2Config, err := syncconf.OAuth2HelperConfigFromMap(registries[0].Oauth2CredentialHelper)
		So(err, ShouldBeNil)
		So(oauth2Config, ShouldNotBeNil)
		So(oauth2Config.TokenURL, ShouldEqual, "https://idp.example.com/token")
		So(oauth2Config.SigningFile, ShouldEqual, "/run/secrets/signing-config.json")
		So(oauth2Config.GrantType, ShouldEqual, "urn:ietf:params:oauth:grant-type:jwt-bearer")
		So(oauth2Config.ClientID, ShouldEqual, "zot-sync")
		So(oauth2Config.ClientSecretFile, ShouldEqual, "/etc/zot/secret")
		So(oauth2Config.Scopes, ShouldResemble, []string{"repository:pull"})
	})

	Convey("an incomplete oauth2CredentialHelper config fails at load time", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"signingFile": "/run/secrets/signing-config.json"
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2-no-tokenurl.json", content)
		cfg := config.New()

		// tokenURL is required
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
	})

	Convey("a misspelled oauth2CredentialHelper key fails at load time", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"tokenURL": "https://idp.example.com/token",
								"signingFile": "/run/secrets/signing-config.json",
								"clientSecret": "misspelled-clientSecretFile"
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2-bad-key.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
	})

	Convey("the token-exchange grant loads with its RFC 8693 fields", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"tokenURL": "https://sts.example.com/v1/token",
								"assertionFile": "/run/secrets/subject-token",
								"grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
								"audience": "//sts.example.com/pools/the-pool/providers/the-provider",
								"subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
								"requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
								"username": "oauth2accesstoken"
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2-token-exchange.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldBeNil)

		registries := cfg.Extensions.Sync.Registries
		So(registries, ShouldHaveLength, 1)

		oauth2Config, err := syncconf.OAuth2HelperConfigFromMap(registries[0].Oauth2CredentialHelper)
		So(err, ShouldBeNil)
		So(oauth2Config.GrantType, ShouldEqual, syncconf.TokenExchangeGrantType)
		So(oauth2Config.Audience, ShouldEqual, "//sts.example.com/pools/the-pool/providers/the-provider")
		So(oauth2Config.SubjectTokenType, ShouldEqual, "urn:ietf:params:oauth:token-type:jwt")
		So(oauth2Config.RequestedTokenType, ShouldEqual, "urn:ietf:params:oauth:token-type:access_token")
		So(oauth2Config.Validate(), ShouldBeNil)
	})

	Convey("the token-exchange grant without an audience fails at load time", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"tokenURL": "https://sts.example.com/v1/token",
								"assertionFile": "/run/secrets/subject-token",
								"grantType": "urn:ietf:params:oauth:grant-type:token-exchange"
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2-no-audience.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
	})

	Convey("an audience without the token-exchange grant fails at load time", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"extensions": {
				"sync": {
					"registries": [
						{
							"urls": ["https://registry.example.com"],
							"onDemand": true,
							"credentialHelper": "oauth2",
							"oauth2CredentialHelper": {
								"tokenURL": "https://idp.example.com/token",
								"assertionFile": "/run/secrets/assertion.jwt",
								"grantType": "urn:ietf:params:oauth:grant-type:jwt-bearer",
								"audience": "//sts.example.com/pools/the-pool/providers/the-provider"
							}
						}
					]
				}
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-sync-oauth2-stray-audience.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
	})
}

func TestLoadConfigurationInjectsHTTPTimeoutDefaults(t *testing.T) {
	Convey("load config sets HTTP read/write/shutdown timeout defaults when not explicitly configured", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080"}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-http-timeouts-unset.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldBeNil)
		So(cfg.HTTP.ReadTimeout, ShouldNotBeNil)
		So(cfg.HTTP.WriteTimeout, ShouldNotBeNil)
		So(cfg.GetHTTPReadTimeout(), ShouldEqual, 60*time.Second)
		So(cfg.GetHTTPWriteTimeout(), ShouldEqual, 60*time.Second)
		So(cfg.GetHTTPShutdownTimeout(), ShouldEqual, 30*time.Second)
	})

	Convey("load config preserves explicit HTTP read/write/shutdown timeout values", t, func() {
		content := `{
			"storage": {"rootDirectory": "/tmp/zot"},
			"http": {
				"address": "127.0.0.1",
				"port": "8080",
				"readTimeout": "45s",
				"writeTimeout": "1m",
				"shutdownTimeout": "2m"
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-http-timeouts-explicit.json", content)
		cfg := config.New()

		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldBeNil)
		So(cfg.HTTP.ReadTimeout, ShouldNotBeNil)
		So(cfg.HTTP.WriteTimeout, ShouldNotBeNil)
		So(cfg.GetHTTPReadTimeout(), ShouldEqual, 45*time.Second)
		So(cfg.GetHTTPWriteTimeout(), ShouldEqual, time.Minute)
		So(cfg.GetHTTPShutdownTimeout(), ShouldEqual, 2*time.Minute)
	})
}

func TestSchema(t *testing.T) {
	Convey("Test schema command", t, func(c C) {
		cmd := cli.NewServerRootCmd()
		buf := bytes.NewBuffer(nil)

		cmd.SetArgs([]string{"schema"})
		cmd.SetOut(buf)

		err := cmd.Execute()
		So(err, ShouldBeNil)

		var schemaDoc map[string]any
		err = json.Unmarshal(buf.Bytes(), &schemaDoc)
		So(err, ShouldBeNil)

		So(schemaDoc["$schema"], ShouldEqual, "http://json-schema.org/draft-07/schema#")
		So(schemaDoc["title"], ShouldEqual, "zot config schema")

		defs, ok := schemaDoc["definitions"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(defs, ShouldContainKey, "zotregistry.dev~1zot~1v2~1pkg~1api~1config.Config")
		So(defs, ShouldContainKey, "zotregistry.dev~1zot~1v2~1pkg~1extensions~1config.ExtensionConfig")

		rootRef, ok := schemaDoc["$ref"].(string)
		So(ok, ShouldBeTrue)
		So(rootRef, ShouldEqual, "#/definitions/zotregistry.dev~01zot~01v2~01pkg~01api~01config.Config")

		configSchema, ok := mustResolveSchemaRef(rootRef, defs)
		So(ok, ShouldBeTrue)
		configProperties, ok := configSchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(configProperties, ShouldContainKey, "distSpecVersion")
		So(configProperties, ShouldContainKey, "storage")
		So(configProperties, ShouldContainKey, "http")
		So(configProperties, ShouldContainKey, "extensions")
		So(configProperties, ShouldNotContainKey, "hTTP")

		storageSchema, ok := mustResolvePropertySchema(configProperties, "storage", defs)
		So(ok, ShouldBeTrue)
		storageProperties, ok := storageSchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(storageProperties, ShouldContainKey, "rootDirectory")
		So(storageProperties, ShouldContainKey, "maxRepoBytes")
		So(storageProperties, ShouldContainKey, "gcDelay")
		So(storageProperties, ShouldContainKey, "gcInterval")
		So(storageProperties, ShouldContainKey, "subPaths")
		So(storageProperties, ShouldNotContainKey, "gcMaxSchedulerDelay")
		So(storageProperties, ShouldNotContainKey, "gCDelay")
		So(storageProperties, ShouldNotContainKey, "gCInterval")

		httpSchema, ok := mustResolvePropertySchema(configProperties, "http", defs)
		So(ok, ShouldBeTrue)
		httpProperties, ok := httpSchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(httpProperties, ShouldContainKey, "address")
		So(httpProperties, ShouldContainKey, "port")
		So(httpProperties, ShouldContainKey, "accessControl")

		extensionsSchema, ok := mustResolvePropertySchema(configProperties, "extensions", defs)
		So(ok, ShouldBeTrue)
		extensionsProperties, ok := extensionsSchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(extensionsProperties, ShouldContainKey, "search")
		So(extensionsProperties, ShouldContainKey, "sync")
		So(extensionsProperties, ShouldContainKey, "metrics")

		syncSchema, ok := mustResolvePropertySchema(extensionsProperties, "sync", defs)
		So(ok, ShouldBeTrue)
		syncProperties, ok := syncSchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(syncProperties, ShouldContainKey, "registries")

		registriesSchema, ok := mustResolvePropertySchema(syncProperties, "registries", defs)
		So(ok, ShouldBeTrue)
		registriesItemSchema, ok := registriesSchema["items"].(map[string]any)
		So(ok, ShouldBeTrue)

		registrySchema, ok := mustResolveSchema(registriesItemSchema, defs)
		So(ok, ShouldBeTrue)
		registryProperties, ok := registrySchema["properties"].(map[string]any)
		So(ok, ShouldBeTrue)
		So(registryProperties, ShouldNotContainKey, "responseHeaderTimeout")
	})
}

func mustResolvePropertySchema(properties map[string]any, name string, defs map[string]any) (map[string]any, bool) {
	schema, ok := properties[name].(map[string]any)
	if !ok {
		return nil, false
	}

	return mustResolveSchema(schema, defs)
}

func mustResolveSchema(schema map[string]any, defs map[string]any) (map[string]any, bool) {
	if schema == nil {
		return nil, false
	}

	if ref, ok := schema["$ref"].(string); ok {
		return mustResolveSchemaRef(ref, defs)
	}

	if anyOf, ok := schema["anyOf"].([]any); ok {
		for _, option := range anyOf {
			optionSchema, ok := option.(map[string]any)
			if !ok {
				continue
			}

			if optionType, ok := optionSchema["type"].(string); ok && optionType == "null" {
				continue
			}

			return mustResolveSchema(optionSchema, defs)
		}
	}

	return schema, true
}

func mustResolveSchemaRef(ref string, defs map[string]any) (map[string]any, bool) {
	defKey := strings.TrimPrefix(ref, "#/definitions/")
	// Decode one JSON Pointer token level to the stored definition key.
	defKey = strings.NewReplacer("~1", "/", "~0", "~").Replace(defKey)
	schema, ok := defs[defKey].(map[string]any)
	if !ok {
		return nil, false
	}

	return schema, true
}

func TestServe(t *testing.T) {
	oldArgs := os.Args

	defer func() { os.Args = oldArgs }()

	Convey("Test serve help", t, func(c C) {
		os.Args = []string{"cli_test", "serve", "-h"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test serve config", t, func(c C) {
		Convey("no config arg", func(c C) {
			os.Args = []string{"cli_test", "serve"}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("two args", func(c C) {
			os.Args = []string{"cli_test", "serve", "config", "second arg"}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("unknown config", func(c C) {
			tempDir := t.TempDir()
			os.Args = []string{"cli_test", "serve", path.Join(tempDir, "/x")}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("non-existent config", func(c C) {
			tempDir := t.TempDir()
			os.Args = []string{"cli_test", "serve", path.Join(tempDir, "/x.yaml")}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("bad config", func(c C) {
			tmpFile := MakeTempFileWithContent(t, "zot-test.json", `{"log":{}}`)

			os.Args = []string{"cli_test", "serve", tmpFile}

			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("config with missing rootDir", func(c C) {
			// missing storage config should result in an error in Controller.Init()
			content := []byte(`{
				"distSpecVersion": "1.1.1",
				"http": {
					"address":"127.0.0.1",
					"port":"8080"
				}
			}`)

			contentStr := string(content)
			tmpFile := MakeTempFileWithContent(t, "zot-test.json", contentStr)

			err := tryInitControllerFromConfigFile(t, tmpFile)
			So(err, ShouldNotBeNil)
		})
	})
}

func TestVerify(t *testing.T) {
	oldArgs := os.Args

	defer func() { os.Args = oldArgs }()

	Convey("Test verify without a config file", t, func(c C) {
		os.Args = []string{"cli_test", "verify"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "accepts 1 arg(s), received 0")
	})

	Convey("Test verify bad config", t, func(c C) {
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", `{"log":{}}`)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify config with no extension", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot"},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify config with dotted config name", t, func(c C) {
		content := `
distspecversion: 1.1.1
http:
  address: 127.0.0.1
  port: 8080
  realm: zot
log:
  level: debug
storage:
  rootdirectory: /tmp/zot
`
		tmpfile := MakeTempFileWithContent(t, ".zot-test", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify config with invalid log level", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot"},
							"log":{"level":"invalid"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "invalid log level")
		So(err.Error(), ShouldContainSubstring, "invalid")
	})

	Convey("Test verify config with valid trace log level", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot"},
							"log":{"level":"trace"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify CVE warn for remote storage", t, func(c C) {
		content := `{
			"storage":{
				"rootDirectory":"/tmp/zot",
				"dedupe":true,
				"remoteCache":false,
				"storageDriver":{
					"name":"s3",
					"rootdirectory":"/zot",
					"region":"us-east-2",
					"bucket":"zot-storage",
					"secure":true,
					"skipverify":false
				}
			},
			"http":{
				"address":"127.0.0.1",
				"port":"8080"
			},
			"extensions":{
				"search": {
					"enable": true,
					"cve": {
						"updateInterval": "24h"
					}
				}
			}
		}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		contentBytes := []byte(`{
			"storage":{
				"rootDirectory":"/tmp/zot",
				"dedupe":true,
				"remoteCache":false,
				"subPaths":{
					"/a": {
						"rootDirectory": "/tmp/zot1",
						"dedupe": false,
						"storageDriver":{
							"name":"s3",
							"rootdirectory":"/zot-a",
							"region":"us-east-2",
							"bucket":"zot-storage",
							"secure":true,
							"skipverify":false
						}
					}
				}
			},
			"http":{
				"address":"127.0.0.1",
				"port":"8080"
			},
			"extensions":{
				"search": {
					"enable": true,
					"cve": {
						"updateInterval": "24h"
					}
				}
			}
		}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test cached db config", t, func(c C) {
		// dedupe true, remote storage, remoteCache true, but no cacheDriver (remote)
		content := `{
			"storage":{
				"rootDirectory":"/tmp/zot",
				"dedupe":true,
				"remoteCache":true,
				"storageDriver":{
					"name":"s3",
					"rootdirectory":"/zot",
					"region":"us-east-2",
					"bucket":"zot-storage",
					"secure":true,
					"skipverify":false
				}
			},
			"http":{
				"address":"127.0.0.1",
				"port":"8080",
				"realm":"zot",
				"auth":{
					"htpasswd":{
						"path":"test/data/htpasswd"
					},
					"failDelay":1
				}
			}
		}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// local storage with remote caching
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":true,
			   "remoteCache":true,
			   "cacheDriver":{
				  "name":"dynamodb",
				  "endpoint":"http://localhost:4566",
				  "region":"us-east-2",
				  "cacheTablename":"BlobTable"
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// unsupported cache driver
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":true,
			   "remoteCache":true,
			   "cacheDriver":{
				  "name":"unsupportedDriver"
			   },
			   "storageDriver":{
				  "name":"s3",
				  "rootdirectory":"/zot",
				  "region":"us-east-2",
				  "bucket":"zot-storage",
				  "secure":true,
				  "skipverify":false
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// remoteCache false but provided cacheDriver config, ignored
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":true,
			   "remoteCache":false,
			   "cacheDriver":{
				  "name":"dynamodb",
				  "endpoint":"http://localhost:4566",
				  "region":"us-east-2",
				  "cacheTablename":"BlobTable"
			   },
			   "storageDriver":{
				  "name":"s3",
				  "rootdirectory":"/zot",
				  "region":"us-east-2",
				  "bucket":"zot-storage",
				  "secure":true,
				  "skipverify":false
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`

		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)

		// SubPaths
		// dedupe true, remote storage, remoteCache true, but no cacheDriver (remote)
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":false,
			   "subPaths":{
				  "/a":{
					 "rootDirectory":"/zot-a",
					 "dedupe":true,
					 "remoteCache":true,
					 "storageDriver":{
						"name":"s3",
						"rootdirectory":"/zot",
						"region":"us-east-2",
						"bucket":"zot-storage",
						"secure":true,
						"skipverify":false
					 }
				  }
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// local storage with remote caching
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":false,
			   "subPaths":{
				  "/a":{
					 "rootDirectory":"/zot-a",
					 "dedupe":true,
					 "remoteCache":true,
					 "cacheDriver":{
						"name":"dynamodb",
						"endpoint":"http://localhost:4566",
						"region":"us-east-2",
						"cacheTablename":"BlobTable"
					 }
				  }
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// unsupported cache driver
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":false,
			   "subPaths":{
				  "/a":{
					 "rootDirectory":"/zot-a",
					 "dedupe":true,
					 "remoteCache":true,
					 "cacheDriver":{
						"name":"badDriverName"
					 },
					 "storageDriver":{
						"name":"s3",
						"rootdirectory":"/zot",
						"region":"us-east-2",
						"bucket":"zot-storage",
						"secure":true,
						"skipverify":false
					 }
				  }
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// remoteCache false but provided cacheDriver config, ignored
		content = `{
			"storage":{
			   "rootDirectory":"/tmp/zot",
			   "dedupe":false,
			   "subPaths":{
				  "/a":{
					 "rootDirectory":"/zot-a",
					 "dedupe":true,
					 "remoteCache":false,
					 "cacheDriver":{
						"name":"dynamodb",
						"endpoint":"http://localhost:4566",
						"region":"us-east-2",
						"cacheTablename":"BlobTable"
					 }
				  }
			   }
			},
			"http":{
			   "address":"127.0.0.1",
			   "port":"8080",
			   "realm":"zot",
			   "auth":{
				  "htpasswd":{
					 "path":"test/data/htpasswd"
				  },
				  "failDelay":1
			   }
			}
		 }`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test session store config", t, func(c C) {
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", "")

		keysContent := `{
				"hashKey": "my-very-secret",
				"encryptKey": "another-secret"
			}`
		tmpSessionKeysFile := MakeTempFileWithContent(t, "keys.json", keysContent)

		testCases := []struct {
			name    string
			config  []byte
			isValid bool
			errMsg  string
		}{
			{
				"Should fail verify if session driver is enabled, but invalid driver provided",
				[]byte(`{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1,
							"sessionDriver":{
								"name": "badDriver"
							}
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`),
				false,
				zerr.ErrBadConfig.Error() +
					": session store driver badDriver is not allowed!",
			},
			{
				"Should fail verify if session driver is enabled, but driver name is not provided",
				[]byte(`{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1,
							"sessionDriver":{
								"url": "redis://localhost"
							}
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`),
				false,
				zerr.ErrBadConfig.Error() + ": must provide session driver name!",
			},
			{
				"Should fail verify if session driver is enabled and sessionKeysFile present",
				fmt.Appendf([]byte{}, `{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1,
							"sessionKeysFile": "%s",
							"sessionDriver":{
								"name": "redis",
								"url": "redis://localhost"
							}
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`, tmpSessionKeysFile),
				false,
				zerr.ErrBadConfig.Error() + ": session keys not supported when redis session driver is used!",
			},
			{
				"Should be successful if session driver config is valid for redis",
				[]byte(`{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1,
							"sessionDriver":{
								"name": "redis",
								"url": "redis://localhost"
							}
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`),
				true,
				"",
			},
			{
				"Should be successful if session driver config is valid for local",
				[]byte(`{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1,
							"sessionDriver":{
								"name": "local"
							}
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`),
				true,
				"",
			},
			{
				"Should be successful if session driver config is missing",
				[]byte(`{
					"storage":{
						"rootDirectory":"/tmp/zot"
					},
					"http":{
						"address":"127.0.0.1",
						"port":"8080",
						"realm":"zot",
						"auth":{
							"htpasswd":{
								"path":"test/data/htpasswd"
							},
							"failDelay":1
						}
					},
					"extensions":{
						"search": {
							"cve": {
								"updateInterval": "2h"
							}
						},
						"ui": {
							"enable": true
						}
					}
				}`),
				true,
				"",
			},
		}

		for _, testCase := range testCases {
			Convey(testCase.name, func() {
				err := os.WriteFile(tmpfile, testCase.config, 0o0600)
				So(err, ShouldBeNil)

				os.Args = []string{"cli_test", "verify", tmpfile}
				err = cli.NewServerRootCmd().Execute()

				if testCase.isValid {
					So(err, ShouldBeNil)
				} else {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldEqual, testCase.errMsg)
				}
			})
		}
	})

	Convey("Test verify with bad gc retention repo patterns", t, func(c C) {
		content := `{
			"distSpecVersion": "1.1.1",
			"storage": {
				"rootDirectory": "/tmp/zot",
				"gc": true,
				"retention": {
					"policies": [
						{
							"repositories": ["["],
							"deleteReferrers": false
						}
					]
				},
				"subPaths":{
					"/a":{
					   "rootDirectory":"/zot-a",
					   "retention": {
							"policies": [
								{
									"repositories": ["**"],
									"deleteReferrers": true
								}
							]
					   }
					}
				 }
			},
			"http": {
				"address": "127.0.0.1",
				"port": "8080"
			},
			"log": {
				"level": "debug"
			}
		}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}

		So(cli.NewServerRootCmd().Execute(), ShouldNotBeNil)
	})

	Convey("Test verify with bad gc image retention tag regex", t, func(c C) {
		content := `{
			"distSpecVersion": "1.1.1",
			"storage": {
				"rootDirectory": "/tmp/zot",
				"gc": true,
				"retention": {
					"dryRun": false,
					"policies": [
						{
							"repositories": ["infra/*"],
							"deleteReferrers": false,
							"deleteUntagged": true,
							"keepTags": [{
								"names": ["["]
							}]
						}
					]
				}
			},
			"http": {
				"address": "127.0.0.1",
				"port": "8080"
			},
			"log": {
				"level": "debug"
			}
		}`

		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}

		So(cli.NewServerRootCmd().Execute(), ShouldNotBeNil)
	})

	Convey("Test apply defaults cache db", t, func(c C) {
		// s3 dedup=false, check for previous dedup usage and set to true if cachedb found
		cacheDir := t.TempDir()
		existingDBPath := path.Join(cacheDir, storageConstants.BoltdbName+storageConstants.DBExtensionName)
		_, err := os.Create(existingDBPath)
		So(err, ShouldBeNil)

		content := fmt.Sprintf(`{"storage":{"rootDirectory":"/tmp/zot", "dedupe": false,
							"storageDriver": {"rootDirectory": "%s"}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`, cacheDir)
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// subpath s3 dedup=false, check for previous dedup usage and set to true if cachedb found
		cacheDir = t.TempDir()
		existingDBPath = path.Join(cacheDir, storageConstants.BoltdbName+storageConstants.DBExtensionName)
		_, err = os.Create(existingDBPath)
		So(err, ShouldBeNil)

		content = fmt.Sprintf(`{"storage":{"rootDirectory":"/tmp/zot", "dedupe": true,
							"subpaths": {"/a": {"rootDirectory":"/tmp/zot1", "dedupe": false,
							"storageDriver": {"rootDirectory": "%s"}}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`, cacheDir)
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		// subpath s3 dedup=false, check for previous dedup usage and set to true if cachedb found
		cacheDir = t.TempDir()

		content = fmt.Sprintf(`{"storage":{"rootDirectory":"/tmp/zot", "dedupe": true,
							"subpaths": {"/a": {"rootDirectory":"/tmp/zot1", "dedupe": true,
							"storageDriver": {"rootDirectory": "%s"}}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`, cacheDir)
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify storage driver different than s3", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot", "storageDriver": {"name": "gcs"}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify subpath storage driver different than s3", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot", "storageDriver": {"name": "s3"},
							"subPaths": {"/a": {"rootDirectory": "/zot-a","storageDriver": {"name": "gcs"}}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify subpath storage config", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a"},"/b": {"rootDirectory": "/zot-a"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		// Two substores of the same type cannot use the same root directory
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")
		So(err.Error(), ShouldContainSubstring, "substore (route: /a)")
		So(err.Error(), ShouldContainSubstring, "substore (route: /b)")

		// sub paths that point to same directory should have same storage config.
		contentBytes := []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"false"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// Two substores of the same type cannot use the same root directory
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")
		So(err.Error(), ShouldContainSubstring, "substore (route: /a)")
		So(err.Error(), ShouldContainSubstring, "substore (route: /b)")

		// the same directory spelled differently is still the same directory.
		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot/"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")

		// sub paths that point to default root directory should not be allowed.
		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot","dedupe":"true"},"/b": {"rootDirectory": "/zot-a"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"false"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s","gcInterval":"1s"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)

		contentBytes = []byte(`{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot","dedupe":"true","gc":"true","gcDelay":"1s","gcInterval":"1s"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`)
		err = os.WriteFile(tmpfile, contentBytes, 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify storage config with different storage types", t, func(c C) {
		// Local and S3 stores with same rootDir should be allowed (different storage types)
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/tmp/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false}}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)

		// Two local stores with same rootDir should be rejected (same storage type)
		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// Two stores of the same type cannot use the same root directory
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")
		So(err.Error(), ShouldContainSubstring, "default storage")
		So(err.Error(), ShouldContainSubstring, "substore (route: /a)")

		// Two S3 stores with same rootDir should be rejected (same storage type)
		content = `{"storage":{"rootDirectory":"/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false,
							"subPaths": {"/a": {"rootDirectory": "/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// Two stores of the same type cannot use the same root directory
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")
		So(err.Error(), ShouldContainSubstring, "default storage")
		So(err.Error(), ShouldContainSubstring, "substore (route: /a)")

		// Local store with nested path inside default local store should be rejected
		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot/subdir"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, substore (route: /a) root directory cannot be inside default storage root directory")

		// S3 store with nested path inside default S3 store should be rejected
		content = `{"storage":{"rootDirectory":"/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false,
							"subPaths": {"/a": {"rootDirectory": "/zot/subdir",
							"storageDriver":{"name":"s3","rootdirectory":"/zot/subdir","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, substore (route: /a) root directory cannot be inside default storage root directory")

		// Local store with nested path inside S3 store should be allowed (different storage types)
		content = `{"storage":{"rootDirectory":"/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false,
							"subPaths": {"/a": {"rootDirectory": "/zot/subdir"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)

		// S3 store with nested path inside local store should be allowed (different storage types)
		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot/subdir",
							"storageDriver":{"name":"s3","rootdirectory":"/tmp/zot/subdir","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)

		// Two local substores with nested paths should be rejected
		// /a is at /tmp/zot-a (not nested in default), /b is nested inside /a
		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a"},
							"/b": {"rootDirectory": "/tmp/zot-a/subdir"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// /b is nested inside /a, validation reports this conflict
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, substore (route: /b) root directory cannot be inside substore (route: /a) root directory")

		// Two S3 substores with nested paths should be rejected
		// /a is at /zot-a (not nested in default), /b is nested inside /a
		content = `{"storage":{"rootDirectory":"/zot",
							"storageDriver":{"name":"s3","rootdirectory":"/zot","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false,
							"subPaths": {"/a": {"rootDirectory": "/zot-a",
							"storageDriver":{"name":"s3","rootdirectory":"/zot-a","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false},
							"/b": {"rootDirectory": "/zot-a/subdir",
							"storageDriver":{"name":"s3","rootdirectory":"/zot-a/subdir","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// /b is nested inside /a, validation reports this conflict
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, substore (route: /b) root directory cannot be inside substore (route: /a) root directory")

		// Local and S3 substores with nested paths should be allowed (different storage types)
		// /a is local at /tmp/zot-a (not nested in default), /b is S3 nested inside /a
		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a"},
							"/b": {"rootDirectory": "/tmp/zot-a/subdir",
							"storageDriver":{"name":"s3","rootdirectory":"/tmp/zot-a/subdir","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)

		// Default local store is inside substore (should be rejected)
		// default is at /tmp/zot-parent/subdir, /a is at /tmp/zot-parent
		content = `{"storage":{"rootDirectory":"/tmp/zot-parent/subdir",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-parent"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// default storage is inside /a, validation reports this conflict
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, default storage root directory cannot be inside substore (route: /a) root directory")

		// Default S3 store is inside substore, with S3, (should be rejected)
		// default is at /zot-parent/subdir, /a is at /zot-parent
		content = `{"storage":{"rootDirectory":"/zot-parent/subdir",
							"storageDriver":{"name":"s3","rootdirectory":"/zot-parent/subdir","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false,
							"subPaths": {"/a": {"rootDirectory": "/zot-parent",
							"storageDriver":{"name":"s3","rootdirectory":"/zot-parent","region":"us-east-2",
							"bucket":"zot-storage","secure":true,"skipverify":false},
							"dedupe":false}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err = cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		// default storage is inside /a, validation reports this conflict
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, default storage root directory cannot be inside substore (route: /a) root directory")
	})

	Convey("Test redirectBlobURL error for local storage", t, func(c C) {
		// Redirect requires a remote driver that can generate an external URL.
		content := `{"storage":{"rootDirectory":"/tmp/zot","redirectBlobURL":true,
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a","redirectBlobURL":true}}},
							"http":{"address":"127.0.0.1","port":"8080"}}`

		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		cfg := config.New()
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage")
	})

	Convey("Test redirectBlobURL error for empty storageDriver map", t, func(c C) {
		// An empty driver map is equivalent to local storage for redirect validation.
		content := `{"storage":{"rootDirectory":"/tmp/zot","redirectBlobURL":true,
							"storageDriver": {},
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a","redirectBlobURL":true,"storageDriver": {}}}},
							"http":{"address":"127.0.0.1","port":"8080"}}`

		tmpfile := MakeTempFileWithContent(t, "zot-test-empty-map.json", content)

		cfg := config.New()
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage")
	})

	Convey("Test redirectBlobURL error for subpath local storage", t, func(c C) {
		// Global storage has no redirect; only the subpath enables it without a driver.
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a","redirectBlobURL":true}}},
							"http":{"address":"127.0.0.1","port":"8080"}}`

		tmpfile := MakeTempFileWithContent(t, "zot-test-subpath-local.json", content)

		cfg := config.New()
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage")
	})

	Convey("Test redirectBlobURL error for subpath empty storageDriver map", t, func(c C) {
		// Global storage has no redirect; subpath has an empty driver map.
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a","redirectBlobURL":true,"storageDriver": {}}}},
							"http":{"address":"127.0.0.1","port":"8080"}}`

		tmpfile := MakeTempFileWithContent(t, "zot-test-subpath-empty-map.json", content)

		cfg := config.New()
		err := cli.LoadConfiguration(cfg, tmpfile)
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring,
			"invalid storage config, redirectBlobURL is supported only for s3/gcs/azure storage")
	})

	Convey("Test verify w/ authorization and w/o authentication", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
		 					"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							 "accessControl":{"repositories":{},"adminPolicy":{"users":["admin"],
							 "actions":["read","create","update","delete"]}}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify w/ authorization and w/ authentication", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1},
							"accessControl":{"repositories":{},"adminPolicy":{"users":["admin"],
							"actions":["read","create","update","delete"]}}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify anonymous authorization", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
		 					"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							 "accessControl":{"repositories":{"**":{"anonymousPolicy": ["read", "create"]},
							 "/repo":{"anonymousPolicy": ["read", "create"]}}
							 }}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify admin policy authz is not allowed if no authn is configured", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
		 					"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
								"accessControl":{
									"repositories":{
										"**":{"defaultPolicy": ["read", "create"]},
										"/repo":{"anonymousPolicy": ["read", "create"]},
									},
									"adminPolicy":{
										"users":["admin"],
										"actions":["read","create","update","delete"]
									}
								}
							}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify default policy authz is not allowed if no authn is configured", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
								"accessControl":{
									"repositories": {
										"**":{"defaultPolicy": ["read", "create"]},
										"/repo":{"anonymousPolicy": ["read", "create"]}
									}
								}
							}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify authz per user policies fail if no authn is configured", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
								"accessControl":{
									"repositories": {
										"/repo":{"anonymousPolicy": ["read", "create"]},
										"/repo2":{
											"policies": [{
												"users": ["charlie"],
												"actions": ["read", "create", "update"]
											}]
										}
									}
								}
							}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify w/ sync and w/o filesystem storage", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot", "storageDriver": {"name": "s3"}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s"}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify w/ sync and w/ filesystem storage", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s"}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with bad sync prefixes", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s",
							"content": [{"prefix":"[repo%^&"}]}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify with deprecated preserveDigest warns but loads", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s",
							"preserveDigest": true}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with bad sync content config", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s",
							"content": [{"prefix":"zot-repo","stripPrefix":true,"destination":"/"}]}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify with non-positive sync reqConcurrent", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"reqConcurrent": 0}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify with non-positive sync reqPerSec", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"reqPerSec": 0}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify rejects non-finite sync reqPerSec", t, func(c C) {
		// JSON can't express NaN/Inf, so use YAML where `.nan`/`.inf` are valid floats that
		// would otherwise slip past a naive `<= 0` check.
		for _, badValue := range []string{".nan", ".inf", "-.inf"} {
			content := `
storage:
  rootDirectory: /tmp/zot
http:
  address: 127.0.0.1
  port: "8080"
  realm: zot
  auth:
    htpasswd:
      path: test/data/htpasswd
    failDelay: 1
extensions:
  sync:
    registries:
      - urls:
          - localhost:9999
        reqPerSec: ` + badValue
			tmpfile := MakeTempFileWithContent(t, "zot-test.yaml", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		}
	})

	Convey("Test verify with valid sync reqConcurrent and reqPerSec", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"reqConcurrent": 30, "reqPerSec": 100}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with non-positive sync maxIdleConnsPerHost", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxIdleConnsPerHost": 0}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify with valid sync disableHTTP2 and maxIdleConnsPerHost", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"reqConcurrent": 16, "disableHTTP2": true, "maxIdleConnsPerHost": 30}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with disableHTTP2 and maxIdleConnsPerHost omitted", t, func(c C) {
		// newClient defaults the idle pool to reqConcurrent in this case (see service.go), so
		// verify must not require maxIdleConnsPerHost to be set alongside disableHTTP2.
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"disableHTTP2": true}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with good sync content config", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s",
							"content": [{"prefix":"zot-repo/*","stripPrefix":true,"destination":"/"}]}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify with bad authorization repo patterns", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1},
							"accessControl":{"repositories":{"[":{"policies":[],"anonymousPolicy":[]}}}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify sync config default tls value", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 1, "retryDelay": "10s",
							"content": [{"prefix":"repo**"}]}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify sync without retry options", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 10, "content": [{"prefix":"repo**"}]}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify sync with maxRetryDelay without retryDelay", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetryDelay": "30s"}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err, ShouldWrap, zerr.ErrBadConfig)
		So(err.Error(), ShouldContainSubstring, "retryDelay is required when using maxRetryDelay")
	})

	Convey("Test verify sync with maxRetryDelay less than retryDelay", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"retryDelay": "30s", "maxRetryDelay": "1s"}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err, ShouldWrap, zerr.ErrBadConfig)
		So(err.Error(), ShouldContainSubstring, "maxRetryDelay must be greater than or equal to retryDelay")
	})

	Convey("Test verify sync with valid maxRetryDelay", t, func(c C) {
		content := `{"storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
							"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
							"maxRetries": 3, "retryDelay": "1s", "maxRetryDelay": "30s"}]}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify config with unknown keys", t, func(c C) {
		content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot"},
							"http": {"url": "127.0.0.1", "port": "8080"},
							"log": {"level": "debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify openid config with missing parameter", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"openid":{"providers":{"oidc":{"issuer":"http://127.0.0.1:5556/dex"}}}}},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify oauth2 config with missing parameter scopes", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"openid":{"providers":{"github":{"clientid":"client_id"}}}}},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify oauth2 config with missing parameter clientid", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"openid":{"providers":{"github":{"scopes":["openid"]}}}}},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify openid config with unsupported provider", t, func(c C) {
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"openid":{"providers":{"unsupported":{"issuer":"http://127.0.0.1:5556/dex"}}}}},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify openid config without apikey extension enabled", t, func(c C) {
		//nolint:gosec // test credentials
		credsContent := `{
			"clientid":"client-id",
			"clientsecret":"client-secret"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
			"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
			"auth":{"openid":{"providers":{"oidc":{"issuer":"http://127.0.0.1:5556/dex",
			"credentialsFile":"%s","scopes":["openid"]}}}}},
			"log":{"level":"debug"}}`,
			tmpCredsFile,
		)
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify config with missing basedn key", t, func(c C) {
		content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot"},
							"http": {"auth": {"ldap": {"address": "ldap", "userattribute": "uid"}},
							"address": "127.0.0.1", "port": "8080"},
							"log": {"level": "debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify config with missing address key", t, func(c C) {
		content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot"},
							"http": {"auth": {"ldap": {"basedn": "ou=Users,dc=example,dc=org", "userattribute": "uid"}},
							"address": "127.0.0.1", "port": "8080"},
							"log": {"level": "debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify config with missing userattribute key", t, func(c C) {
		content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot"},
							"http": {"auth": {"ldap": {"basedn": "ou=Users,dc=example,dc=org", "address": "ldap"}},
							"address": "127.0.0.1", "port": "8080"},
							"log": {"level": "debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
	})

	Convey("Test verify good config", t, func(c C) {
		content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot"},
							"http": {"address": "127.0.0.1", "port": "8080"},
							"log": {"level": "debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		os.Args = []string{"cli_test", "verify", tmpfile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify good session keys config with both keys", t, func(c C) {
		//nolint:gosec // test credentials
		credsContent := `{
			"hashKey":"very-secret",
			"encryptKey":"another-secret"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth":{"htpasswd":{"path":"test/data/htpasswd"}, "sessionKeysFile": "%s", 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify good session keys config with one key", t, func(c C) {
		//nolint:gosec // test credentials
		credsContent := `{
			"hashKey":"very-secret"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth":{"htpasswd":{"path":"test/data/htpasswd"}, "sessionKeysFile": "%s", 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify good ldap config", t, func(c C) {
		//nolint:gosec // test credentials
		credsContent := `{
			"bindDN":"cn=ldap-searcher,ou=Users,dc=example,dc=org",
			"bindPassword":"ldap-searcher-password"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth": { "ldap": { "credentialsFile": "%v", "address": "ldap.example.org", "port": 389, 
			"startTLS": false, "baseDN": "ou=Users,dc=example,dc=org", 
			"userAttribute": "uid", "userGroupAttribute": "memberOf", "skipVerify": true, "subtreeSearch": true }, 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test verify bad ldap config: key is missing", t, func(c C) {
		// `bindDN` key is missing
		//nolint:gosec // test credentials
		credsContent := `{
			"bindPassword":"ldap-searcher-password"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth": { "ldap": { "credentialsFile": "%v", "address": "ldap.example.org", "port": 389, 
			"startTLS": false, "baseDN": "ou=Users,dc=example,dc=org", 
			"userAttribute": "uid", "userGroupAttribute": "memberOf", "skipVerify": true, "subtreeSearch": true }, 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "invalid server config")
	})

	Convey("Test verify bad ldap config: unused key", t, func(c C) {
		//nolint:gosec // test credentials
		credsContent := `{
			"bindDN":"cn=ldap-searcher,ou=Users,dc=example,dc=org",
			"bindPassword":"ldap-searcher-password",
			"extraKey": "extraValue"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth": { "ldap": { "credentialsFile": "%v", "address": "ldap.example.org", "port": 389, 
			"startTLS": false, "baseDN": "ou=Users,dc=example,dc=org", 
			"userAttribute": "uid", "userGroupAttribute": "memberOf", "skipVerify": true, "subtreeSearch": true }, 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "invalid server config")
	})

	Convey("Test verify bad ldap config: empty credentials file", t, func(c C) {
		// `bindDN` key is missing
		credsContent := ``
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth": { "ldap": { "credentialsFile": "%v", "address": "ldap.example.org", "port": 389, 
			"startTLS": false, "baseDN": "ou=Users,dc=example,dc=org", 
			"userAttribute": "uid", "userGroupAttribute": "memberOf", "skipVerify": true, "subtreeSearch": true }, 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "invalid server config")
	})

	Convey("Test verify bad ldap config: no keys set in credentials file", t, func(c C) {
		// empty json
		credsContent := `{}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{ "distSpecVersion": "1.1.1",
			"storage": { "rootDirectory": "/tmp/zot" }, "http": { "address": "127.0.0.1", "port": "8080", 
			"auth": { "ldap": { "credentialsFile": "%v", "address": "ldap.example.org", "port": 389, 
			"startTLS": false, "baseDN": "ou=Users,dc=example,dc=org", 
			"userAttribute": "uid", "userGroupAttribute": "memberOf", "skipVerify": true, "subtreeSearch": true }, 
			"failDelay": 5 } }, "log": { "level": "debug" } }`,
			tmpCredsFile,
		)
		tmpFile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		os.Args = []string{"cli_test", "verify", tmpFile}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "invalid server config")
	})

	Convey("Test verify mTLS config validation", t, func(c C) {
		Convey("Test valid mTLS config with CommonName", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"]
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldBeNil)
		})

		Convey("Test valid mTLS config with URI and pattern", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["URI", "CommonName"],
							"uriSanPattern": "spiffe://example.org/workload/(.*)"
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldBeNil)
		})

		Convey("Test valid mTLS config with all valid identity attributes", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName", "CN", "Subject", "DN", "Email",
							"rfc822name", "URI", "URL", "DNSName", "DNS"]
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldBeNil)
		})

		Convey("Test invalid identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["InvalidAttribute"]
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "unsupported identity attribute")
			So(err.Error(), ShouldContainSubstring, "InvalidAttribute")
		})

		Convey("Test DNSANIndex without URI/URL identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"],
							"dnsSanIndex": 1
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "dnsSanIndex is only supported for URI/URL MTLS identity attribute")
		})

		Convey("Test EmailSANIndex without URI/URL identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"],
							"emailSanIndex": 1
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "emailSanIndex is only supported for URI/URL MTLS identity attribute")
		})

		Convey("Test URISANIndex without URI/URL identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"],
							"uriSanIndex": 1
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "uriSanIndex is only supported for URI/URL MTLS identity attribute")
		})

		Convey("Test URISANPattern without URI/URL identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"],
							"uriSanPattern": "spiffe://example.org/workload/(.*)"
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "uriSanPattern is only supported for URI/URL MTLS identity attribute")
		})

		Convey("Test invalid regex pattern for URISANPattern", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["URI"],
							"uriSanPattern": "[invalid(regex"
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "invalid URI SAN pattern")
		})

		Convey("Test valid mTLS config with URL identity attribute", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"tls": {
						"cert": "test/data/server.cert",
						"key": "test/data/server.key",
						"cacert": "test/data/ca.crt"
					},
					"auth": {
						"mtls": {
							"identityAttributes": ["URL"],
							"uriSanPattern": "spiffe://example.org/workload/(.*)",
							"uriSanIndex": 0
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldBeNil)
		})

		Convey("Test mTLS config without TLS (should fail - mTLS requires TLS)", func() {
			content := `{
				"distSpecVersion": "1.1.1",
				"storage": {
					"rootDirectory": "/tmp/zot"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080",
					"realm": "zot",
					"auth": {
						"mtls": {
							"identityAttributes": ["CommonName"]
						}
					}
				},
				"log": {
					"level": "debug"
				}
			}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "verify", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "mTLS configuration requires TLS to be enabled with CA certificate")
		})
	})
}

func TestApiKeyConfig(t *testing.T) {
	Convey("Test API Keys are enabled if OpenID is enabled", t, func(c C) {
		config := config.New()
		//nolint:gosec // test credentials
		credsContent := `{
			"clientid":"client-id",
			"clientsecret":"client-secret"
		}`
		tmpCredsFile := MakeTempFileWithContent(t, "zot-cred.json", credsContent)

		configContent := fmt.Sprintf(`{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
			"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
			"auth":{"openid":{"providers":{"oidc":{"issuer":"http://127.0.0.1:5556/dex",
			"credentialsFile":"%s","scopes":["openid"]}}}}},
			"log":{"level":"debug"}}`,
			tmpCredsFile,
		)
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", configContent)

		err := cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldBeNil)
		So(config.HTTP.Auth, ShouldNotBeNil)
		So(config.HTTP.Auth.APIKey, ShouldBeTrue)
	})

	Convey("Test API Keys are not enabled by default", t, func(c C) {
		config := config.New()
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot"},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		err := cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldBeNil)
		So(config.HTTP.Auth, ShouldNotBeNil)
		So(config.HTTP.Auth.APIKey, ShouldBeFalse)
	})

	Convey("Test API Keys are not enabled if OpenID is not enabled", t, func(c C) {
		config := config.New()
		content := `{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"}}},
							"log":{"level":"debug"}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

		err := cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldBeNil)
		So(config.HTTP.Auth, ShouldNotBeNil)
		So(config.HTTP.Auth.APIKey, ShouldBeFalse)
	})
}

func TestServeAPIKey(t *testing.T) {
	oldArgs := os.Args

	defer func() { os.Args = oldArgs }()

	Convey("apikey implicitly enabled", t, func(c C) {
		content := `{
					"storage": {
						"rootDirectory": "%s"
					},
					"http": {
						"address": "127.0.0.1",
						"port": "0",
						"auth": {
							"apikey": true
						}
					},
					"log": {
						"level": "debug",
						"output": "%s"
					}
				}`

		logPath, _, err := runCLIWithConfig(t, content)
		So(err, ShouldBeNil)
		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)

		So(string(data), ShouldContainSubstring, "\"APIKey\":true")
		// verify configuration settings message is present
		So(string(data), ShouldContainSubstring, "configuration settings")
		// verify authentication methods status messages are present
		verifyAuthenticationLogs(data, map[string]bool{
			"jwt bearer authentication":       false,
			"oidc bearer authentication":      false,
			"basic authentication (htpasswd)": false,
			"basic authentication (LDAP)":     false,
			"basic authentication (API key)":  true,
			"OpenID authentication":           false,
			"mutual TLS authentication":       false,
		})
	})

	Convey("apikey disabled", t, func(c C) {
		content := `{
					"storage": {
						"rootDirectory": "%s"
					},
					"http": {
						"address": "127.0.0.1",
						"port": "0",
						"auth": {
							"apikey": false
						}
					},
					"log": {
						"level": "debug",
						"output": "%s"
					}
				}`

		logPath, _, err := runCLIWithConfig(t, content)
		So(err, ShouldBeNil)
		data, err := os.ReadFile(logPath)
		So(err, ShouldBeNil)

		So(string(data), ShouldContainSubstring, "\"APIKey\":false")
		// verify configuration settings message is present
		So(string(data), ShouldContainSubstring, "configuration settings")
		// verify authentication methods status messages are present
		verifyAuthenticationLogs(data, map[string]bool{
			"jwt bearer authentication":       false,
			"oidc bearer authentication":      false,
			"basic authentication (htpasswd)": false,
			"basic authentication (LDAP)":     false,
			"basic authentication (API key)":  false,
			"OpenID authentication":           false,
			"mutual TLS authentication":       false,
		})
	})
}

func TestLoadConfig(t *testing.T) {
	Convey("Test viper load config", t, func(c C) {
		config := config.New()
		err := cli.LoadConfiguration(config, "../../../examples/config-policy.json")
		So(err, ShouldBeNil)
	})
	Convey("Test subpath config combination", t, func(c C) {
		config := config.New()
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/tmp/zot","dedupe":"true","gc":"true","gcDelay":"1s","gcInterval":"1s"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
		err := cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s","gcInterval":"1s"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"1s"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"false"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true","gcDelay":"0s"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true","gc":"true"},
							"/b": {"rootDirectory": "/b","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		// Two substores of the same type cannot use the same root directory
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "cannot use the same root directory")
		So(err.Error(), ShouldContainSubstring, "substore (route: /a)")
		So(err.Error(), ShouldContainSubstring, "substore (route: /b)")
	})

	Convey("Test HTTP port", t, func() {
		config := config.New()
		content := `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-b","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
		err := cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-b","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"-1","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)

		content = `{"storage":{"rootDirectory":"/tmp/zot",
							"subPaths": {"/a": {"rootDirectory": "/zot-a","dedupe":"true"},
							"/b": {"rootDirectory": "/zot-a","dedupe":"true"}}},
							"http":{"address":"127.0.0.1","port":"65536","realm":"zot",
							"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}}}`
		err = os.WriteFile(tmpfile, []byte(content), 0o0600)
		So(err, ShouldBeNil)
		err = cli.LoadConfiguration(config, tmpfile)
		So(err, ShouldNotBeNil)
	})
}

func TestGC(t *testing.T) {
	Convey("Test GC config", t, func(c C) {
		config := config.New()
		err := cli.LoadConfiguration(config, "../../../examples/config-multiple.json")
		So(err, ShouldBeNil)
		So(config.Storage.GCDelay, ShouldEqual, storageConstants.DefaultGCDelay)
		err = cli.LoadConfiguration(config, "../../../examples/config-gc.json")
		So(err, ShouldBeNil)
		So(config.Storage.GCDelay, ShouldNotEqual, storageConstants.DefaultGCDelay)
		err = cli.LoadConfiguration(config, "../../../examples/config-gc-periodic.json")
		So(err, ShouldBeNil)
	})

	Convey("Test GC config corner cases", t, func(c C) {
		contents, err := os.ReadFile("../../../examples/config-gc.json")
		So(err, ShouldBeNil)

		Convey("GC delay without GC", func() {
			config := config.New()
			err = json.Unmarshal(contents, config)
			config.Storage.GC = false

			contents, err = json.MarshalIndent(config, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "gc-config.json", string(contents))
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
		})

		Convey("GC interval without GC", func() {
			config := config.New()
			err = json.Unmarshal(contents, config)
			config.Storage.GC = false
			config.Storage.GCDelay = 0
			config.Storage.GCInterval = 24 * time.Hour

			contents, err = json.MarshalIndent(config, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "gc-config.json", string(contents))
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
		})

		Convey("Negative GC delay", func() {
			config := config.New()
			err = json.Unmarshal(contents, config)
			config.Storage.GCDelay = -1 * time.Second

			contents, err = json.MarshalIndent(config, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "gc-config.json", string(contents))
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldNotBeNil)
		})

		Convey("GC delay when GC = false", func() {
			config := config.New()

			content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot",
			"gc": false}, "http": {"address": "127.0.0.1", "port": "8080"},
			"log": {"level": "debug"}}`

			file := MakeTempFileWithContent(t, "gc-false-config.json", content)
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
			So(config.Storage.GCDelay, ShouldEqual, 0)
		})

		Convey("Negative GC interval", func() {
			config := config.New()
			err = json.Unmarshal(contents, config)
			config.Storage.GCInterval = -1 * time.Second

			contents, err = json.MarshalIndent(config, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "gc-config.json", string(contents))
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldNotBeNil)
		})

		Convey("Valid GC time window", func() {
			config := config.New()
			err = json.Unmarshal(contents, config)

			contents, err = json.MarshalIndent(config, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "gc-config.json", string(contents))
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
		})

		Convey("Invalid GC time window", func() {
			config := config.New()

			content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot",
			"gc": true, "gcDelay": "1h", "gcTimeWindow": "not-a-window"}, "http": {"address": "127.0.0.1", "port": "8080"},
			"log": {"level": "debug"}}`

			file := MakeTempFileWithContent(t, "gc-time-window-config.json", content)
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldNotBeNil)
		})

		Convey("GC time window when GC = false", func() {
			config := config.New()

			content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot",
			"gc": false, "gcTimeWindow": "01:00-08:00"}, "http": {"address": "127.0.0.1", "port": "8080"},
			"log": {"level": "debug"}}`

			file := MakeTempFileWithContent(t, "gc-time-window-false-config.json", content)
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
		})

		Convey("Invalid GC time window in subPath", func() {
			config := config.New()

			content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot",
			"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a", "gc": true, "gcDelay": "1h",
			"gcTimeWindow": "not-a-window"}}},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"log": {"level": "debug"}}`

			file := MakeTempFileWithContent(t, "gc-subpath-time-window-config.json", content)
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldNotBeNil)
		})

		Convey("GC time window in subPath when subPath GC = false", func() {
			config := config.New()

			content := `{"distSpecVersion": "1.0.0", "storage": {"rootDirectory": "/tmp/zot",
			"subPaths": {"/a": {"rootDirectory": "/tmp/zot-a", "gc": false,
			"gcTimeWindow": "01:00-08:00"}}},
			"http": {"address": "127.0.0.1", "port": "8080"},
			"log": {"level": "debug"}}`

			file := MakeTempFileWithContent(t, "gc-subpath-time-window-disabled-config.json", content)
			err = cli.LoadConfiguration(config, file)
			So(err, ShouldBeNil)
		})
	})
}

func TestScrub(t *testing.T) {
	oldArgs := os.Args

	defer func() { os.Args = oldArgs }()

	Convey("Test scrub help", t, func(c C) {
		os.Args = []string{"cli_test", "scrub", "-h"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldBeNil)
	})

	Convey("Test scrub no args", t, func(c C) {
		os.Args = []string{"cli_test", "scrub"}
		err := cli.NewServerRootCmd().Execute()
		So(err, ShouldNotBeNil)
		So(err.Error(), ShouldContainSubstring, "accepts 1 arg(s), received 0")
	})

	Convey("Test scrub config", t, func(c C) {
		Convey("non-existent config", func(c C) {
			tempDir := t.TempDir()
			os.Args = []string{"cli_test", "scrub", path.Join(tempDir, "/x.yaml")}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("unknown config", func(c C) {
			tempDir := t.TempDir()
			os.Args = []string{"cli_test", "scrub", path.Join(tempDir, "/x")}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("bad config", func(c C) {
			content := `{"log":{}}`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "scrub", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("server is running", func(c C) {
			config := config.New()
			config.HTTP.Port = "0"
			controller := api.NewController(config)

			dir := t.TempDir()

			controller.Config.Storage.RootDirectory = dir
			ctrlManager := NewControllerManager(controller)
			ctrlManager.StartAndWait()

			defer ctrlManager.StopServer()

			port := strconv.Itoa(ctrlManager.Port())

			content := fmt.Sprintf(`{
				"storage": {
					"rootDirectory": "%s"
				},
				"http": {
					"port": %s
				},
				"log": {
					"level": "debug"
				}
			}
			`, dir, port)
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "scrub", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("no image store provided", func(c C) {
			content := `{
				"storage": {
					"rootDirectory": ""
				},
				"http": {
					"port": "0"
				},
				"log": {
					"level": "debug"
				}
			}
			`
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "scrub", tmpfile}
			err := cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})

		Convey("bad index.json", func(c C) {
			dir := t.TempDir()

			repoName := "badindex"

			repo := filepath.Join(dir, repoName)
			if err := os.MkdirAll(filepath.Join(repo, "blobs"), 0o755); err != nil {
				panic(err)
			}

			var err error
			if _, err = os.Stat(repo + "/oci-layout"); err != nil {
				content := []byte(`{"imageLayoutVersion": "1.0.0"}`)
				if err = os.WriteFile(repo+"/oci-layout", content, 0o600); err != nil {
					panic(err)
				}
			}

			if _, err = os.Stat(repo + "/index.json"); err != nil {
				content := []byte(`not a JSON content`)
				if err = os.WriteFile(repo+"/index.json", content, 0o600); err != nil {
					panic(err)
				}
			}

			content := fmt.Sprintf(`{
				"storage": {
					"rootDirectory": "%s"
				},
				"http": {
					"port": "0"
				},
				"log": {
					"level": "debug"
				}
			}
			`, dir)
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			os.Args = []string{"cli_test", "scrub", tmpfile}
			err = cli.NewServerRootCmd().Execute()
			So(err, ShouldNotBeNil)
		})
	})
}

func TestUpdateLDAPConfig(t *testing.T) {
	Convey("updateLDAPConfig errors while unmarshaling ldap config", t, func() {
		ldapConfigContent := "bad-json"
		ldapConfigPath := MakeTempFileWithContent(t, "ldap.json", ldapConfigContent)

		configStr := fmt.Sprintf(`
		{
			"Storage": {
				"RootDirectory": "%s"
			},
			"HTTP": {
				"Address": "%s",
				"Port": "%s",
				"Auth": {
					"LDAP": {
						"CredentialsFile":    "%s",
						"BaseDN":             "%v",
						"UserAttribute":      "uid",
						"UserGroupAttribute": "memberOf",
						"Insecure":           true,
						"Address":            "%v",
						"Port":               %v
					}
				}
			}
		}`, t.TempDir(), "127.0.0.1", "8000", ldapConfigPath, "LDAPBaseDN", "LDAPAddress", 1000)

		configPath := MakeTempFileWithContent(t, "config.json", configStr)

		err := cli.LoadConfiguration(config.New(), configPath)
		So(err, ShouldNotBeNil)

		err = os.Chmod(ldapConfigPath, 0o600)
		So(err, ShouldBeNil)

		err = cli.LoadConfiguration(config.New(), configPath)
		So(err, ShouldNotBeNil)
	})

	Convey("unauthenticated LDAP config", t, func() {
		tempDir := t.TempDir()

		configStr := fmt.Sprintf(`
		{
			"Storage": {
				"RootDirectory": "%s"
			},
			"HTTP": {
				"Address": "%s",
				"Port": "%s",
				"Auth": {
					"LDAP": {
						"BaseDN":             "%v",
						"UserAttribute":      "uid",
						"UserGroupAttribute": "memberOf",
						"Insecure":           true,
						"Address":            "%v",
						"Port":               %v
					}
				}
			}
		}`, tempDir, "127.0.0.1", "8000", "LDAPBaseDN", "LDAPAddress", 1000)

		configPath := MakeTempFileWithContent(t, "config.json", configStr)

		err := cli.LoadConfiguration(config.New(), configPath)
		So(err, ShouldBeNil)
	})
}

func TestClusterConfig(t *testing.T) {
	baseExamplePath := "../../../examples/scale-out-cluster-cloud/"

	Convey("Should successfully load example configs for cloud", t, func() {
		for memberIdx := range 3 {
			cfgFileToLoad := fmt.Sprintf("%s/config-cluster-member%d.json", baseExamplePath, memberIdx)
			cfg := config.New()
			err := cli.LoadConfiguration(cfg, cfgFileToLoad)
			So(err, ShouldBeNil)
		}
	})

	Convey("Should successfully load example TLS configs for cloud", t, func() {
		for memberIdx := range 3 {
			cfgFileToLoad := fmt.Sprintf("%s/tls/config-cluster-member%d.json", baseExamplePath, memberIdx)
			cfg := config.New()
			err := cli.LoadConfiguration(cfg, cfgFileToLoad)
			So(err, ShouldBeNil)
		}
	})

	Convey("Should reject scale out cluster invalid cases", t, func() {
		cfgFileContents, err := os.ReadFile(baseExamplePath + "config-cluster-member0.json")
		So(err, ShouldBeNil)

		Convey("Should reject empty members list", func() {
			cfg := config.New()
			err := json.Unmarshal(cfgFileContents, cfg)
			So(err, ShouldBeNil)

			// set the members to an empty list
			cfg.Cluster.Members = []string{}

			cfgFileContents, err := json.MarshalIndent(cfg, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "cluster-config.json", string(cfgFileContents))
			err = cli.LoadConfiguration(cfg, file)
			So(err, ShouldNotBeNil)
		})

		Convey("Should reject missing members list", func() {
			cfg := config.New()

			configStr := `
			{
				"storage": {
					"RootDirectory": "/tmp/example"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "800"
				},
				"cluster" {
					"hashKey": "loremipsumdolors"
				}
			}`

			file := MakeTempFileWithContent(t, "cluster-config.json", configStr)
			err = cli.LoadConfiguration(cfg, file)
			So(err, ShouldNotBeNil)
		})

		Convey("Should reject missing hashkey", func() {
			cfg := config.New()

			configStr := `
			{
				"storage": {
					"RootDirectory": "/tmp/example"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "800"
				},
				"cluster" {
					"members": ["127.0.0.1:9000"]
				}
			}`

			file := MakeTempFileWithContent(t, "cluster-config.json", configStr)
			err = cli.LoadConfiguration(cfg, file)
			So(err, ShouldNotBeNil)
		})

		Convey("Should reject a hashkey that is too short", func() {
			cfg := config.New()
			err := json.Unmarshal(cfgFileContents, cfg)
			So(err, ShouldBeNil)

			// set the hashkey to a string shorter than 16 characters
			cfg.Cluster.HashKey = "fifteencharacte"

			cfgFileContents, err := json.MarshalIndent(cfg, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "cluster-config.json", string(cfgFileContents))
			err = cli.LoadConfiguration(cfg, file)
			So(err, ShouldNotBeNil)
		})

		Convey("Should reject a hashkey that is too long", func() {
			cfg := config.New()
			err := json.Unmarshal(cfgFileContents, cfg)
			So(err, ShouldBeNil)

			// set the hashkey to a string longer than 16 characters
			cfg.Cluster.HashKey = "seventeencharacte"

			cfgFileContents, err := json.MarshalIndent(cfg, "", " ")
			So(err, ShouldBeNil)

			file := MakeTempFileWithContent(t, "cluster-config.json", string(cfgFileContents))
			err = cli.LoadConfiguration(cfg, file)
			So(err, ShouldNotBeNil)
		})
	})
}

// run cli and return output (logPath, rootDir, error).
//
//nolint:unparam // rootDir used by callers waiting for Trivy DB, build tags may not be available.
func runCLIWithConfig(t *testing.T, config string) (string, string, error) {
	t.Helper()
	logPath := MakeTempFilePath(t, "zot-log.txt")

	rootDir := t.TempDir()
	// config must use fmt placeholders for rootDirectory and log output only;
	// http.port must be hardcoded as "0" (kernel-assigned).
	config = fmt.Sprintf(config, rootDir, logPath)

	cfgfile := MakeTempFileWithContent(t, "zot-test.json", config)

	if err := startServerFromConfigFile(t, cfgfile); err != nil {
		return "", "", err
	}

	return logPath, rootDir, nil
}

// tryInitControllerFromConfigFile loads config and initializes a controller without
// starting the HTTP server. InitController shuts down partial init on failure.
func tryInitControllerFromConfigFile(t *testing.T, cfgPath string) error {
	t.Helper()

	conf := config.New()
	if err := cli.LoadConfiguration(conf, cfgPath); err != nil {
		return err
	}

	_, _, err := cli.InitController(conf, cfgPath)

	return err
}

// startServerFromConfigFile loads config, starts a hot-reloading controller, and
// waits until it serves. It registers shutdown on both Convey Reset (per-case)
// and t.Cleanup (test end).
func startServerFromConfigFile(t *testing.T, cfgPath string) error {
	t.Helper()

	_, err := startServerFromConfigFileURL(t, cfgPath)

	return err
}

// startServerFromConfigFileURL is startServerFromConfigFile returning the base
// URL the server bound to, so a test that talks to it can leave the port as "0"
// rather than reserving one before the bind.
func startServerFromConfigFileURL(t *testing.T, cfgPath string) (string, error) {
	t.Helper()

	conf := config.New()
	if err := cli.LoadConfiguration(conf, cfgPath); err != nil {
		return "", err
	}

	ctlr, hotReloader, err := cli.InitController(conf, cfgPath)
	if err != nil {
		return "", err
	}

	ctrlManager := NewControllerManager(ctlr)
	go ctrlManager.RunServer()

	stop := sync.OnceFunc(func() {
		hotReloader.Stop()
		ctlr.Shutdown()
	})
	t.Cleanup(stop)
	Reset(stop)

	ctrlManager.WaitServerReady()

	return ctrlManager.BaseURL(), nil
}

func TestRetentionDelayDefaults(t *testing.T) {
	Convey("Test retention delay defaults to GC delay", t, func() {
		Convey("When retention delay is not specified, it should default to GC delay", func() {
			config := config.New()

			// Config with GC enabled but no retention delay specified
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"gc": true,
					"gcDelay": "2h"
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify GC delay is set correctly
			So(config.Storage.GCDelay, ShouldEqual, 2*time.Hour)
			// Verify retention delay defaults to GC delay
			So(config.Storage.Retention.Delay, ShouldEqual, 2*time.Hour)
		})

		Convey("When retention delay is explicitly specified, it should use that value", func() {
			config := config.New()

			// Config with explicit retention delay
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"gc": true,
					"gcDelay": "2h",
					"retention": {
						"delay": "3h"
					}
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify GC delay is set correctly
			So(config.Storage.GCDelay, ShouldEqual, 2*time.Hour)
			// Verify retention delay uses explicit value
			So(config.Storage.Retention.Delay, ShouldEqual, 3*time.Hour)
		})

		Convey("When GC is disabled, retention delay should be 0", func() {
			config := config.New()

			// Config with GC disabled
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"gc": false
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify GC delay is 0 when GC is disabled
			So(config.Storage.GCDelay, ShouldEqual, 0)
			// Verify retention delay is 0 when GC is disabled
			So(config.Storage.Retention.Delay, ShouldEqual, 0)
		})

		Convey("When GC delay is not specified, retention delay should default to default GC delay", func() {
			config := config.New()

			// Config with GC enabled but no gcDelay specified
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"gc": true
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify GC delay defaults to default value
			So(config.Storage.GCDelay, ShouldEqual, storageConstants.DefaultGCDelay)
			// Verify retention delay defaults to default GC delay
			So(config.Storage.Retention.Delay, ShouldEqual, storageConstants.DefaultGCDelay)
		})
	})

	Convey("Test subpath retention delay defaults to subpath GC delay", t, func() {
		Convey("When subpath retention delay is not specified, it should default to subpath GC delay", func() {
			config := config.New()

			// Config with subpath GC enabled but no retention delay specified
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"subPaths": {
						"/a": {
							"rootDirectory": "/tmp/zot-a",
							"gc": true,
							"gcDelay": "30m"
						}
					}
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify subpath GC delay is set correctly
			So(config.Storage.SubPaths["/a"].GCDelay, ShouldEqual, 30*time.Minute)
			// Verify subpath retention delay defaults to subpath GC delay
			So(config.Storage.SubPaths["/a"].Retention.Delay, ShouldEqual, 30*time.Minute)
		})

		Convey("When subpath retention delay is explicitly specified, it should use that value", func() {
			config := config.New()

			// Config with explicit subpath retention delay
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"subPaths": {
						"/a": {
							"rootDirectory": "/tmp/zot-a",
							"gc": true,
							"gcDelay": "30m",
							"retention": {
								"delay": "45m"
							}
						}
					}
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify subpath GC delay is set correctly
			So(config.Storage.SubPaths["/a"].GCDelay, ShouldEqual, 30*time.Minute)
			// Verify subpath retention delay uses explicit value
			So(config.Storage.SubPaths["/a"].Retention.Delay, ShouldEqual, 45*time.Minute)
		})

		Convey("When subpath GC is not specified, retention delay should default to default GC delay", func() {
			config := config.New()

			// Config with subpath but no GC settings
			content := `{
				"storage": {
					"rootDirectory": "/tmp/zot",
					"subPaths": {
						"/a": {
							"rootDirectory": "/tmp/zot-a",
							"gc": true
						}
					}
				},
				"http": {
					"address": "127.0.0.1",
					"port": "8080"
				}
			}`
			configPath := MakeTempFileWithContent(t, "zot-test.json", content)

			err := cli.LoadConfiguration(config, configPath)
			So(err, ShouldBeNil)

			// Verify subpath GC delay defaults to default value
			So(config.Storage.SubPaths["/a"].GCDelay, ShouldEqual, storageConstants.DefaultGCDelay)
			// Verify subpath retention delay defaults to default GC delay
			So(config.Storage.SubPaths["/a"].Retention.Delay, ShouldEqual, storageConstants.DefaultGCDelay)
		})
	})
}

func TestBearerASMConfigValidation(t *testing.T) {
	Convey("Test bearer ASM config validation", t, func() {
		Convey("Reject both cert and awsSecretsManager", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"cert": "/some/cert.pem",
							"awsSecretsManager": {"region": "us-east-1", "secretName": "my-secret"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Reject upstream token endpoint without service", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"upstreamTokenEndpoint": {"realm": "https://auth.example.com/token"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Reject invalid upstream token endpoint realm", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"upstreamTokenEndpoint": {"realm": "/token", "service": "upstream"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Valid upstream token endpoint config is accepted", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"upstreamTokenEndpoint": {"realm": "https://auth.example.com/token", "service": "upstream"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})

		Convey("Reject insecure upstream token endpoint by default", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"upstreamTokenEndpoint": {"realm": "http://auth.example.com/token", "service": "upstream"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Allow insecure upstream token endpoint with explicit opt-in", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"upstreamTokenEndpoint": {
								"realm": "http://auth.example.com/token", "service": "upstream",
								"allowInsecureHttp": true
							}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})

		Convey("Reject empty region", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"awsSecretsManager": {"region": "", "secretName": "my-secret"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Reject empty secretName", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"awsSecretsManager": {"region": "us-east-1", "secretName": ""}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Reject negative refreshInterval", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"awsSecretsManager": {"region": "us-east-1", "secretName": "my-secret", "refreshInterval": "-1s"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Valid ASM config is accepted", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080",
					"auth": {
						"bearer": {
							"realm": "test", "service": "test",
							"awsSecretsManager": {"region": "us-east-1", "secretName": "my-secret"}
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})
	})
}

func TestMetricsConfigurationValidation(t *testing.T) {
	Convey("Test metrics config", t, func() {
		Convey("Allow no metrics config", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})

		Convey("Allow empty metrics config", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})

		Convey("Allow only metrics enabled", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})
	})

	Convey("Test metrics path validation", t, func() {
		Convey("Reject / as metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "/"
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrDisallowedMetricsPath)
		})

		Convey("Reject /v2 as metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "/v2"
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrDisallowedMetricsPath)
		})

		Convey("Reject /v2/ as metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "/v2/"
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrInvalidMetricsPath)
		})

		Convey("Reject /abcd/.. as metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "/abcd/.."
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrInvalidMetricsPath)
		})

		Convey("Reject abcd as metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "abcd"
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrInvalidMetricsPathPrefix)
		})

		Convey("Reject blank metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": ""
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err, ShouldWrap, zerr.ErrInvalidMetricsPath)
		})

		Convey("Allow valid metrics path", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"metrics": {
						"enable": true,
						"prometheus": {
							"path": "/abcd"
						}
					}
				}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})
	})
}

func TestVerifyEventsConfig(t *testing.T) {
	Convey("events typePrefix validation", t, func() {
		makeContent := func(typePrefix string) string {
			return `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {
					"address": "127.0.0.1", "port": "8080"
				},
				"extensions": {
					"events": {
						"enable": true,
						"typePrefix": "` + typePrefix + `",
						"sinks": [{
							"type": "http",
							"address": "http://127.0.0.1:8000",
							"timeout": "10s"
						}]
					}
				}
			}`
		}

		for _, typePrefix := range []string{".example", "example.", "com..example"} {
			Convey("Reject typePrefix "+typePrefix, func() {
				cfg := config.New()
				tmpfile := MakeTempFileWithContent(t, "zot-test.json", makeContent(typePrefix))
				err := cli.LoadConfiguration(cfg, tmpfile)
				So(err, ShouldNotBeNil)
				So(err, ShouldWrap, zerr.ErrBadConfig)
			})
		}

		Convey("Allow a valid typePrefix", func() {
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", makeContent("com.example.registry"))
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})
	})
}

func TestManifestCheckIntervalConfig(t *testing.T) {
	Convey("manifestCheckInterval validation", t, func() {
		Convey("Parse a valid manifestCheckInterval", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "manifestCheckInterval": "10m"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].ManifestCheckInterval, ShouldEqual, 10*time.Minute)
		})

		Convey("Omitting manifestCheckInterval leaves it disabled", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].ManifestCheckInterval, ShouldEqual, time.Duration(0))
		})

		Convey("A zero manifestCheckInterval is accepted without onDemand", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h", "manifestCheckInterval": "0s"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})

		Convey("Reject manifestCheckInterval when onDemand is false", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h", "manifestCheckInterval": "10m"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "manifestCheckInterval requires onDemand to be enabled")
		})

		Convey("Accept a negative manifestCheckInterval to never check stored tags upstream", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "manifestCheckInterval": -1}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].ManifestCheckInterval, ShouldBeLessThan, 0)
		})

		Convey("Reject a negative manifestCheckInterval when onDemand is false", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h", "manifestCheckInterval": -1}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "manifestCheckInterval requires onDemand to be enabled")
		})

		Convey("manifestCheckInterval coexists with a periodic upstream on another registry", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [
					{"urls":["localhost:9999"], "onDemand": true, "manifestCheckInterval": "1h"},
					{"urls":["localhost:9998"], "onDemand": true, "pollInterval": "12h", "manifestCheckInterval": "30m"}
				]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
		})
	})
}

func TestManifestCheckTimeoutConfig(t *testing.T) {
	Convey("manifestCheckTimeout validation", t, func() {
		Convey("Parse a valid manifestCheckTimeout", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "manifestCheckTimeout": "15s"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].ManifestCheckTimeout, ShouldEqual, 15*time.Second)
		})

		Convey("Omitting manifestCheckTimeout leaves it disabled", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].ManifestCheckTimeout, ShouldEqual, time.Duration(0))
		})

		Convey("Reject a negative manifestCheckTimeout", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "manifestCheckTimeout": "-15s"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "manifestCheckTimeout cannot be negative")
		})

		Convey("Reject manifestCheckTimeout when onDemand is false", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h", "manifestCheckTimeout": "15s"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "manifestCheckTimeout requires onDemand to be enabled")
		})
	})
}

func TestOnDemandInBackgroundConfig(t *testing.T) {
	Convey("onDemandInBackground validation", t, func() {
		Convey("Accept onDemandInBackground with onDemand", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "onDemandInBackground": true}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].IsOnDemandInBackgroundEnabled(), ShouldBeTrue)
		})

		Convey("Reject onDemandInBackground without onDemand", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "onDemandInBackground": true}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "onDemandInBackground requires onDemand to be enabled")
		})

		Convey("Reject onDemandInBackground with manifestCheckInterval", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "onDemandInBackground": true, "manifestCheckInterval": "1h"}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "onDemandInBackground is incompatible with manifestCheckInterval")
		})

		Convey("Reject onDemandInBackground with a negative manifestCheckInterval", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "onDemandInBackground": true, "manifestCheckInterval": -1}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "onDemandInBackground is incompatible with manifestCheckInterval")
		})
	})
}

func TestSyncPlatformsConfig(t *testing.T) {
	Convey("platforms validation", t, func() {
		Convey("Accept valid platforms including empty string", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h",
				"platforms": ["linux/amd64", "linux/arm64", "amd64", ""]}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].Platforms, ShouldResemble,
				[]string{"linux/amd64", "linux/arm64", "amd64", ""})
		})

		Convey("Reject invalid platforms entry", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h",
				"platforms": ["linux/amd64", "not a platform!!!"]}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "invalid platforms entry")
		})

		Convey("Accept content platforms override and reject invalid content platforms", func() {
			valid := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h",
				"platforms": ["linux/amd64"],
				"content": [{"prefix": "special/**", "platforms": ["linux/arm64", ""]}]}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", valid)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].Content[0].Platforms, ShouldNotBeNil)
			So(*cfg.Extensions.Sync.Registries[0].Content[0].Platforms, ShouldResemble,
				[]string{"linux/arm64", ""})

			invalid := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": false, "pollInterval": "12h",
				"content": [{"prefix": "special/**", "platforms": ["bad!!!"]}]}]}}}`
			cfg = config.New()
			tmpfile = MakeTempFileWithContent(t, "zot-test-bad.json", invalid)
			err = cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "invalid platforms entry")
		})
	})
}

func TestSyncExcludeConfig(t *testing.T) {
	Convey("exclude validation", t, func() {
		Convey("Accept valid exclude patterns", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "content": [{"prefix": "**"}],
				"exclude": ["private/**", "/internal/app"]}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldBeNil)
			So(cfg.Extensions.Sync.Registries[0].Exclude, ShouldResemble,
				[]string{"private/**", "/internal/app"})
		})

		Convey("Reject an exclude pattern that does not compile", func() {
			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot",
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [{"urls":["localhost:9999"],
				"onDemand": true, "exclude": ["private/**", "[repo%^&"]}]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			err := cli.LoadConfiguration(cfg, tmpfile)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "sync exclude pattern could not be compiled")
		})
	})
}

func TestStreamingSyncConfig(t *testing.T) {
	Convey("stream validation", t, func() {
		validRegistry := `{"urls":["https://localhost:9999"], "onDemand": true, "stream": true}`

		loadWithRegistry := func(t *testing.T, registryJSON string) error {
			t.Helper()

			content := `{"storage":{"rootDirectory":"/tmp/zot"},
				"http":{"address":"127.0.0.1","port":"8080","realm":"zot","compat": ["docker2s2"],
				"auth":{"htpasswd":{"path":"test/data/htpasswd"},"failDelay":1}},
				"extensions":{"sync": {"registries": [` + registryJSON + `]}}}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			return cli.LoadConfiguration(cfg, tmpfile)
		}

		Convey("A valid stream config is accepted", func() {
			err := loadWithRegistry(t, validRegistry)
			So(err, ShouldBeNil)
		})

		Convey("stream: false is unaffected by the extra restrictions", func() {
			err := loadWithRegistry(t,
				`{"urls":["localhost:9999"], "onDemand": true, "maxRetries": 3, "retryDelay": "5s", "stream": false}`)
			So(err, ShouldBeNil)
		})

		Convey("Reject stream without onDemand", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": false, "pollInterval": "12h", "stream": true}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream requires onDemand to be enabled")
		})

		Convey("Reject stream combined with maxRetries", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,`+
					` "maxRetries": 3, "retryDelay": "5s"}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream cannot be combined with maxRetries/retryDelay")
		})

		Convey("Reject stream combined with onDemandInBackground", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true, "onDemandInBackground": true}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream cannot be combined with onDemandInBackground")
		})

		Convey("Accept stream and onDemandInBackground on different registries for the same repo", func() {
			// Validation is per registry, so this is allowed; onDemandInBackground wins at request
			// time (see IsStreamingEnabledForRepo).
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,`+
					` "content": [{"prefix": "library/**"}]},`+
					`{"urls":["https://localhost:9998"], "onDemand": true, "onDemandInBackground": true,`+
					` "content": [{"prefix": "library/**"}]}`)
			So(err, ShouldBeNil)
		})

		Convey("Reject stream combined with tlsVerify: false", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true, "tlsVerify": false}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream cannot be combined with tlsVerify: false")
		})

		Convey("Reject stream combined with an http upstream URL", func() {
			err := loadWithRegistry(t,
				`{"urls":["http://localhost:9999"], "onDemand": true, "stream": true}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream requires https upstream URLs")
		})

		Convey("Reject stream with a bare host:port upstream URL", func() {
			// url.Parse reads "localhost:9999" as scheme "localhost" with no host.
			err := loadWithRegistry(t,
				`{"urls":["localhost:9999"], "onDemand": true, "stream": true}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream requires https upstream URLs")
		})

		Convey("Reject stream with a non-https scheme or no host", func() {
			for _, rawURL := range []string{"ftp://localhost:9999", "https://", "https:///v2"} {
				err := loadWithRegistry(t,
					`{"urls":["`+rawURL+`"], "onDemand": true, "stream": true}`)
				So(err, ShouldNotBeNil)
				So(err, ShouldWrap, zerr.ErrBadConfig)
				So(err.Error(), ShouldContainSubstring, "stream requires https upstream URLs")
			}
		})

		Convey("Reject stream when any one of several URLs isn't https", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999", "localhost:9998"], "onDemand": true, "stream": true}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "stream requires https upstream URLs")
		})

		Convey("Reject a non-positive maxConcurrentStreams", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true, "maxConcurrentStreams": 0}`)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "maxConcurrentStreams must be greater than 0")
		})

		Convey("A positive maxConcurrentStreams is accepted", func() {
			err := loadWithRegistry(t,
				`{"urls":["https://localhost:9999"], "onDemand": true, "stream": true, "maxConcurrentStreams": 8}`)
			So(err, ShouldBeNil)
		})

		Convey("Reject disagreeing maxConcurrentStreams across streaming registries", func() {
			regA := `{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,` +
				` "maxConcurrentStreams": 8, "content": [{"prefix": "a/**"}]}`
			regB := `{"urls":["https://localhost:9998"], "onDemand": true, "stream": true,` +
				` "maxConcurrentStreams": 4, "content": [{"prefix": "b/**"}]}`

			err := loadWithRegistry(t, regA+","+regB)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "maxConcurrentStreams must be the same across every streaming registry")
		})

		Convey("Streaming registries that agree on maxConcurrentStreams are accepted", func() {
			regA := `{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,` +
				` "maxConcurrentStreams": 8, "content": [{"prefix": "a/**"}]}`
			regB := `{"urls":["https://localhost:9998"], "onDemand": true, "stream": true,` +
				` "maxConcurrentStreams": 8, "content": [{"prefix": "b/**"}]}`

			err := loadWithRegistry(t, regA+","+regB)
			So(err, ShouldBeNil)
		})

		Convey("Reject an unset maxConcurrentStreams followed by an explicit one that differs from the default", func() {
			// The shared manager is built from the first streaming registry, so regA (unset,
			// default 32) would win and regB's 8 be ignored. Unset must be compared as the default.
			regA := `{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,` +
				` "content": [{"prefix": "a/**"}]}`
			regB := `{"urls":["https://localhost:9998"], "onDemand": true, "stream": true,` +
				` "maxConcurrentStreams": 8, "content": [{"prefix": "b/**"}]}`

			err := loadWithRegistry(t, regA+","+regB)
			So(err, ShouldNotBeNil)
			So(err, ShouldWrap, zerr.ErrBadConfig)
			So(err.Error(), ShouldContainSubstring, "maxConcurrentStreams must be the same across every streaming registry")
		})

		Convey("Streaming registries that all leave maxConcurrentStreams unset are accepted", func() {
			regA := `{"urls":["https://localhost:9999"], "onDemand": true, "stream": true,` +
				` "content": [{"prefix": "a/**"}]}`
			regB := `{"urls":["https://localhost:9998"], "onDemand": true, "stream": true,` +
				` "content": [{"prefix": "b/**"}]}`

			err := loadWithRegistry(t, regA+","+regB)
			So(err, ShouldBeNil)
		})
	})
}

func TestAPIKeyMaxLifetimeConfig(t *testing.T) {
	Convey("Test apikeyMaxLifetime config", t, func() {
		makeConfig := func(auth string) string {
			return `{"distSpecVersion": "1.1.1", "storage": {"rootDirectory": "/tmp/zot"},
			"http": {"address": "127.0.0.1", "port": "8080", "auth": ` + auth + `},
			"log": {"level": "debug"}}`
		}

		Convey("Duration string", func() {
			conf := config.New()
			file := MakeTempFileWithContent(t, "apikey-max-lifetime.json",
				makeConfig(`{"apikey": true, "apikeyMaxLifetime": "720h"}`))
			err := cli.LoadConfiguration(conf, file)
			So(err, ShouldBeNil)
			So(conf.HTTP.Auth.APIKeyMaxLifetime, ShouldEqual, 720*time.Hour)
		})

		Convey("Negative", func() {
			conf := config.New()
			file := MakeTempFileWithContent(t, "apikey-max-lifetime.json",
				makeConfig(`{"apikey": true, "apikeyMaxLifetime": "-1h"}`))
			err := cli.LoadConfiguration(conf, file)
			So(err, ShouldWrap, zerr.ErrBadConfig)
		})

		Convey("Without apikey: ignored, not an error", func() {
			conf := config.New()
			file := MakeTempFileWithContent(t, "apikey-max-lifetime.json",
				makeConfig(`{"apikeyMaxLifetime": "1h"}`))
			err := cli.LoadConfiguration(conf, file)
			So(err, ShouldBeNil)
		})
	})
}

func TestValidateOTelConfig(t *testing.T) {
	Convey("Test OTel config validation", t, func() {
		load := func(otel string) error {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {"address": "127.0.0.1", "port": "8080"},
				"extensions": {"otel": ` + otel + `}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)

			return cli.LoadConfiguration(cfg, tmpfile)
		}

		invalid := map[string]struct {
			otel string
			want error
		}{
			"protocol http/protobuf": {`{"enable":true,"protocol":"http/protobuf"}`, zerr.ErrInvalidOTelProtocol},
			"bad protocol":           {`{"enable":true,"protocol":"udp"}`, zerr.ErrInvalidOTelProtocol},
			"sample ratio too high":  {`{"enable":true,"traces":{"sampleRatio":1.5}}`, zerr.ErrInvalidOTelSampleRatio},
			"sample ratio negative":  {`{"enable":true,"traces":{"sampleRatio":-0.1}}`, zerr.ErrInvalidOTelSampleRatio},
			"cert without key":       {`{"enable":true,"tls":{"cert":"/tmp/c.pem"}}`, zerr.ErrInvalidOTelTLS},
			"missing CA file":        {`{"enable":true,"tls":{"caCert":"/nonexistent/ca.pem"}}`, zerr.ErrInvalidOTelTLS},
			"insecure with tls":      {`{"enable":true,"insecure":true,"tls":{"caCert":"/x"}}`, zerr.ErrInvalidOTelTLS},
			"https with insecure":    {`{"enable":true,"endpoint":"https://c:4318","insecure":true}`, zerr.ErrInvalidOTelTLS},
			"http with tls": {
				`{"enable":true,"endpoint":"http://c:4318","tls":{"cert":"/x","key":"/y"}}`,
				zerr.ErrInvalidOTelTLS,
			},
			"ftp endpoint":         {`{"enable":true,"endpoint":"ftp://c"}`, zerr.ErrInvalidOTelEndpoint},
			"non numeric port":     {`{"enable":true,"endpoint":"c:notaport"}`, zerr.ErrInvalidOTelEndpoint},
			"URL with credentials": {`{"enable":true,"endpoint":"https://u:p@c:4318"}`, zerr.ErrInvalidOTelEndpoint},
			"URL with query":       {`{"enable":true,"endpoint":"https://c:4318/?k=v"}`, zerr.ErrInvalidOTelEndpoint},
			"URL with fragment":    {`{"enable":true,"endpoint":"https://c:4318/#f"}`, zerr.ErrInvalidOTelEndpoint},
			"HTTPS with insecure":  {`{"enable":true,"endpoint":"HTTPS://c:4318","insecure":true}`, zerr.ErrInvalidOTelTLS},
			"HTTP with tls": {
				`{"enable":true,"endpoint":"HTTP://c:4318","tls":{"cert":"/x","key":"/y"}}`,
				zerr.ErrInvalidOTelTLS,
			},
			"negative metrics period": {`{"enable":true,"metrics":{"interval":"-1s"}}`, zerr.ErrInvalidOTelInterval},
		}

		for name, tc := range invalid {
			Convey("rejects "+name, func() {
				err := load(tc.otel)
				So(err, ShouldNotBeNil)
				So(errors.Is(err, tc.want), ShouldBeTrue)
				So(errors.Is(err, zerr.ErrBadConfig), ShouldBeTrue)
			})
		}

		valid := map[string]string{
			"protocol http":      `{"enable":true,"protocol":"http"}`,
			"protocol grpc":      `{"enable":true,"protocol":"grpc"}`,
			"host and port":      `{"enable":true,"endpoint":"c:4317"}`,
			"https with path":    `{"enable":true,"endpoint":"https://c:4318/base"}`,
			"empty endpoint":     `{"enable":true}`,
			"disabled and bad":   `{"enable":false,"protocol":"udp"}`,
			"interval and ratio": `{"enable":true,"metrics":{"interval":"30s"},"traces":{"sampleRatio":0.5}}`,
			"http with insecure": `{"enable":true,"endpoint":"http://c:4318","insecure":true}`,
			"upper-case scheme":  `{"enable":true,"endpoint":"HTTPS://c:4318/base"}`,
		}

		for name, otel := range valid {
			Convey("accepts "+name, func() {
				So(load(otel), ShouldBeNil)
			})
		}

		Convey("the endpoint error does not show a secret from the endpoint", func() {
			for _, endpoint := range []string{
				"https://user:s3cr3t@c:4318", "https://c:4318/?token=s3cr3t", "https://c:4318/#s3cr3t",
				"ftp://user:s3cr3t@c", "s3cr3t-host:notaport", "s3cr3t-host", "s3cr3t@host:4317",
			} {
				err := load(`{"enable":true,"endpoint":"` + endpoint + `"}`)
				So(err, ShouldNotBeNil)
				So(errors.Is(err, zerr.ErrInvalidOTelEndpoint), ShouldBeTrue)
				So(err.Error(), ShouldNotContainSubstring, "s3cr3t")
			}

			err := load(`{"enable":true,"endpoint":"token@host:4317"}`)
			So(errors.Is(err, zerr.ErrInvalidOTelEndpoint), ShouldBeTrue)
			So(err.Error(), ShouldNotContainSubstring, "token")

			err = load(`{"enable":true,"endpoint":"https://user:s3cr3t@c:4318"}`)
			So(err.Error(), ShouldContainSubstring, "headers")
		})

		Convey("accepts TLS with existing CA, cert and key files", func() {
			dir := t.TempDir()

			caCert, caKey, err := tlsutils.GenerateCACert()
			So(err, ShouldBeNil)

			caPath := filepath.Join(dir, "ca.crt")
			So(os.WriteFile(caPath, caCert, 0o600), ShouldBeNil)

			certPath := filepath.Join(dir, "client.crt")
			keyPath := filepath.Join(dir, "client.key")
			So(tlsutils.GenerateClientCertToFile(caCert, caKey, certPath, keyPath, nil), ShouldBeNil)

			So(load(`{"enable":true,"endpoint":"https://c:4318","tls":{"caCert":"`+caPath+
				`","cert":"`+certPath+`","key":"`+keyPath+`"}}`), ShouldBeNil)
			So(load(`{"enable":true,"endpoint":"c:4317","tls":{"caCert":"`+caPath+`"}}`), ShouldBeNil)
		})

		Convey("loads lowercase otel key into config", func() {
			content := `{
				"storage": {"rootDirectory": "/tmp/zot"},
				"http": {"address": "127.0.0.1", "port": "8080"},
				"extensions": {"otel": {"enable": true, "endpoint": "c:4317", "serviceName": "zot-x",
					"headers": {"Authorization": "Bearer t"}, "metrics": {"interval": "30s"}}}
			}`
			cfg := config.New()
			tmpfile := MakeTempFileWithContent(t, "zot-test.json", content)
			So(cli.LoadConfiguration(cfg, tmpfile), ShouldBeNil)
			So(cfg.Extensions.IsOTelEnabled(), ShouldBeTrue)
			So(cfg.Extensions.OTel.Endpoint, ShouldEqual, "c:4317")
			So(cfg.Extensions.OTel.ServiceName, ShouldEqual, "zot-x")
			// viper lower-cases map keys. Header names are case-insensitive.
			So(cfg.Extensions.OTel.Headers["authorization"], ShouldEqual, "Bearer t")
			So(cfg.Extensions.OTel.Metrics.Interval, ShouldEqual, 30*time.Second)
		})
	})
}
