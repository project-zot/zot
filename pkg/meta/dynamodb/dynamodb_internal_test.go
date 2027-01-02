package dynamodb

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/smithy-go/middleware"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	. "github.com/smartystreets/goconvey/convey"

	"google.golang.org/protobuf/proto"

	"zotregistry.dev/zot/v2/pkg/log"
	proto_go "zotregistry.dev/zot/v2/pkg/meta/proto/gen"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/meta/version"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
	tskip "zotregistry.dev/zot/v2/pkg/test/skip"
)

func TestWrapperErrors(t *testing.T) {
	tskip.SkipDynamo(t)

	const region = "us-east-2"

	endpoint := os.Getenv("DYNAMODBMOCK_ENDPOINT")

	uuid, err := guuid.NewV4()
	if err != nil {
		panic(err)
	}

	repoMetaTablename := "RepoMetadataTable" + uuid.String()
	userDataTablename := "UserDataTable" + uuid.String()
	apiKeyTablename := "ApiKeyTable" + uuid.String()

	versionTablename := "Version" + uuid.String()

	Convey("Create table errors", t, func() {
		badEndpoint := endpoint + "1"

		cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
		So(err, ShouldBeNil)

		dynamoWrapper := DynamoDB{
			Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
				o.BaseEndpoint = aws.String(badEndpoint)
			}),
			RepoMetaTablename: repoMetaTablename,
			VersionTablename:  versionTablename,
			UserDataTablename: userDataTablename,
			APIKeyTablename:   apiKeyTablename,
			Patches:           version.GetDynamoDBPatches(),
			Log:               log.NewTestLogger(),
		}

		// The table creation should fail as the endpoint is not configured correctly
		err = dynamoWrapper.createTable(dynamoWrapper.RepoMetaTablename)
		So(err, ShouldNotBeNil)

		err = dynamoWrapper.createVersionTable()
		So(err, ShouldNotBeNil)

		err = dynamoWrapper.createTable(dynamoWrapper.APIKeyTablename)
		So(err, ShouldNotBeNil)
	})

	Convey("Delete table errors", t, func() {
		cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
		So(err, ShouldBeNil)

		dynamoWrapper := DynamoDB{
			Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
				o.BaseEndpoint = aws.String(endpoint)
			}),
			RepoMetaTablename: repoMetaTablename,
			VersionTablename:  versionTablename,
			UserDataTablename: userDataTablename,
			Patches:           version.GetDynamoDBPatches(),
			Log:               log.NewTestLogger(),
		}

		// The tables were not created so delete calls fail, but dynamoWrapper should not error
		err = dynamoWrapper.deleteTable(dynamoWrapper.RepoMetaTablename)
		So(err, ShouldBeNil)
	})

	Convey("Create version table behavior", t, func() {
		cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
		So(err, ShouldBeNil)

		Convey("createVersionTable sets version for new table", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)
			versionTablename := "Version" + uuid.String()

			dynamoWrapper := DynamoDB{
				Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
					o.BaseEndpoint = aws.String(endpoint)
				}),
				VersionTablename: versionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			// Create version table - should set version
			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)
			defer func() {
				_ = dynamoWrapper.deleteTable(versionTablename)
			}()

			// Verify version was set
			actualVersion, err := getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, version.CurrentVersion)
		})

		Convey("New sets version when version table already exists but version doesn't", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)

			client := dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
				o.BaseEndpoint = aws.String(endpoint)
			})

			params := DBDriverParameters{
				RepoMetaTablename:      "RepoMetadataTable" + uuid.String(),
				RepoBlobsInfoTablename: "RepoBlobsTable" + uuid.String(),
				ImageMetaTablename:     "ImageMetaTable" + uuid.String(),
				UserDataTablename:      "UserDataTable" + uuid.String(),
				APIKeyTablename:        "ApiKeyTable" + uuid.String(),
				VersionTablename:       "Version" + uuid.String(),
			}

			dynamoWrapper := DynamoDB{
				Client:           client,
				VersionTablename: params.VersionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			err = dynamoWrapper.createTable(params.VersionTablename)
			So(err, ShouldBeNil)

			defer func() {
				for _, tableName := range []string{
					params.RepoMetaTablename,
					params.RepoBlobsInfoTablename,
					params.ImageMetaTablename,
					params.UserDataTablename,
					params.APIKeyTablename,
					params.VersionTablename,
				} {
					_ = dynamoWrapper.deleteTable(tableName)
				}
			}()

			_, err = New(client, params, log.NewTestLogger())
			So(err, ShouldBeNil)

			actualVersion, err := getVersion(client, params.VersionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, version.CurrentVersion)
		})

		Convey("createVersionTable sets version when table exists but version doesn't", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)
			versionTablename := "Version" + uuid.String()

			dynamoWrapper := DynamoDB{
				Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
					o.BaseEndpoint = aws.String(endpoint)
				}),
				VersionTablename: versionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			// Create table first without version
			err = dynamoWrapper.createTable(versionTablename)
			So(err, ShouldBeNil)
			defer func() {
				_ = dynamoWrapper.deleteTable(versionTablename)
			}()

			// Now create version table - should set version even though table exists
			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)

			// Verify version was set
			actualVersion, err := getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, version.CurrentVersion)
		})

		Convey("createVersionTable does not overwrite existing version", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)
			versionTablename := "Version" + uuid.String()

			dynamoWrapper := DynamoDB{
				Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
					o.BaseEndpoint = aws.String(endpoint)
				}),
				VersionTablename: versionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			// Create version table first - sets version to CurrentVersion
			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)
			defer func() {
				_ = dynamoWrapper.deleteTable(versionTablename)
			}()

			// Manually set a different version
			err = setVersion(dynamoWrapper.Client, versionTablename, "V2")
			So(err, ShouldBeNil)

			// Verify version is V2
			actualVersion, err := getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, "V2")

			// Call createVersionTable again - should not overwrite existing version
			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)

			// Verify version is still V2, not overwritten
			actualVersion, err = getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, "V2")
		})

		Convey("createVersionTable tolerates concurrent CreateTable", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)
			versionTablename := "Version" + uuid.String()

			dynamoWrapper := DynamoDB{
				Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
					o.BaseEndpoint = aws.String(endpoint)
				}),
				VersionTablename: versionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			var wg sync.WaitGroup

			errs := make(chan error, 2)

			for range 2 {
				wg.Go(func() {
					errs <- dynamoWrapper.createVersionTable()
				})
			}

			wg.Wait()
			close(errs)

			for err := range errs {
				So(err, ShouldBeNil)
			}

			defer func() {
				_ = dynamoWrapper.deleteTable(versionTablename)
			}()

			actualVersion, err := getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, version.CurrentVersion)
		})

		Convey("createVersionTable is idempotent - can be called multiple times", func() {
			uuid, err := guuid.NewV4()
			So(err, ShouldBeNil)
			versionTablename := "Version" + uuid.String()

			dynamoWrapper := DynamoDB{
				Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
					o.BaseEndpoint = aws.String(endpoint)
				}),
				VersionTablename: versionTablename,
				Patches:          version.GetDynamoDBPatches(),
				Log:              log.NewTestLogger(),
			}

			// Call createVersionTable multiple times
			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)
			defer func() {
				_ = dynamoWrapper.deleteTable(versionTablename)
			}()

			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)

			err = dynamoWrapper.createVersionTable()
			So(err, ShouldBeNil)

			// Verify version is set correctly
			actualVersion, err := getVersion(dynamoWrapper.Client, versionTablename)
			So(err, ShouldBeNil)
			So(actualVersion, ShouldEqual, version.CurrentVersion)
		})
	})

	Convey("createTableIfNotExists", t, func() {
		cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
		So(err, ShouldBeNil)

		uuid, err := guuid.NewV4()
		So(err, ShouldBeNil)
		tableName := "RepoMetadataTable" + uuid.String()

		dynamoWrapper := DynamoDB{
			Client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
				o.BaseEndpoint = aws.String(endpoint)
			}),
			Log: log.NewTestLogger(),
		}

		err = dynamoWrapper.createTable(tableName)
		So(err, ShouldBeNil)
		defer func() {
			_ = dynamoWrapper.deleteTable(tableName)
		}()

		err = dynamoWrapper.createTableIfNotExists(tableName)
		So(err, ShouldBeNil)
	})
}

func TestIgnoreResourceInUseError(t *testing.T) {
	Convey("ignoreResourceInUseError", t, func() {
		So(ignoreResourceInUseError(nil), ShouldBeNil)

		inUseErr := &types.ResourceInUseException{Message: aws.String("table exists")}
		So(ignoreResourceInUseError(inUseErr), ShouldBeNil)

		otherErr := errors.New("create table failed")
		So(ignoreResourceInUseError(otherErr), ShouldEqual, otherErr)
	})
}

func TestCreateVersionTableCreateErrors(t *testing.T) {
	const (
		region           = "us-east-2"
		versionTablename = "VersionTest"
		describeTableOp  = "DynamoDB_20120810.DescribeTable"
		createTableOp    = "DynamoDB_20120810.CreateTable"
		updateItemOp     = "DynamoDB_20120810.UpdateItem"
		resourceNotFound = `{"__type":"com.amazon.coral.service#ResourceNotFoundException","message":"not found"}`
		resourceInUse    = `{"__type":"com.amazon.coral.service#ResourceInUseException","message":"already exists"}`
		internalError    = `{"__type":"com.amazon.coral.service#InternalServerError","message":"boom"}`
		activeTable      = `{"Table":{"TableName":"VersionTest","TableStatus":"ACTIVE"}}`
	)

	newTestClient := func(handler func(target string) (int, string)) *dynamodb.Client {
		cfg, err := config.LoadDefaultConfig(context.Background(),
			config.WithRegion(region),
			config.WithCredentialsProvider(aws.AnonymousCredentials{}),
			config.WithHTTPClient(&http.Client{
				Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
					target := req.Header.Get("X-Amz-Target")
					status, body := handler(target)

					return &http.Response{
						StatusCode: status,
						Body:       io.NopCloser(bytes.NewBufferString(body)),
						Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.0"}},
						Request:    req,
					}, nil
				}),
			}),
		)
		So(err, ShouldBeNil)

		return dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
			o.BaseEndpoint = aws.String("http://dynamodb.test")
		})
	}

	Convey("createVersionTable propagates non-ResourceInUse CreateTable errors", t, func() {
		client := newTestClient(func(target string) (int, string) {
			switch target {
			case describeTableOp:
				return http.StatusBadRequest, resourceNotFound
			case createTableOp:
				return http.StatusInternalServerError, internalError
			default:
				return http.StatusInternalServerError, internalError
			}
		})

		dynamoWrapper := DynamoDB{
			Client:           client,
			VersionTablename: versionTablename,
			Log:              log.NewTestLogger(),
		}

		err := dynamoWrapper.createVersionTable()
		So(err, ShouldNotBeNil)
	})

	Convey("createVersionTable tolerates ResourceInUseException from CreateTable", t, func() {
		describeCount := 0

		client := newTestClient(func(target string) (int, string) {
			switch target {
			case describeTableOp:
				describeCount++

				if describeCount == 1 {
					return http.StatusBadRequest, resourceNotFound
				}

				return http.StatusOK, activeTable
			case createTableOp:
				return http.StatusBadRequest, resourceInUse
			case updateItemOp:
				return http.StatusOK, `{}`
			default:
				return http.StatusInternalServerError, internalError
			}
		})

		dynamoWrapper := DynamoDB{
			Client:           client,
			VersionTablename: versionTablename,
			Log:              log.NewTestLogger(),
		}

		err := dynamoWrapper.createVersionTable()
		So(err, ShouldBeNil)
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// Helper function to get version from DynamoDB
func getVersion(client *dynamodb.Client, versionTablename string) (string, error) {
	resp, err := client.GetItem(context.TODO(), &dynamodb.GetItemInput{
		TableName: aws.String(versionTablename),
		Key: map[string]types.AttributeValue{
			"TableKey": &types.AttributeValueMemberS{
				Value: version.DBVersionKey,
			},
		},
	})
	if err != nil {
		return "", err
	}

	if resp.Item == nil {
		return "", nil
	}

	var versionValue string
	err = attributevalue.Unmarshal(resp.Item["Version"], &versionValue)
	if err != nil {
		return "", err
	}

	return versionValue, nil
}

// Helper function to set version in DynamoDB
func setVersion(client *dynamodb.Client, versionTablename string, versionValue string) error {
	mdAttributeValue, err := attributevalue.Marshal(versionValue)
	if err != nil {
		return err
	}

	_, err = client.UpdateItem(context.TODO(), &dynamodb.UpdateItemInput{
		ExpressionAttributeNames: map[string]string{
			"#V": "Version",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":Version": mdAttributeValue,
		},
		Key: map[string]types.AttributeValue{
			"TableKey": &types.AttributeValueMemberS{
				Value: version.DBVersionKey,
			},
		},
		TableName:        aws.String(versionTablename),
		UpdateExpression: aws.String("SET #V = :Version"),
	})

	return err
}

// TestGetRepoMetaHonorsConsistentRead checks GetRepoMeta asks DynamoDB for a strongly consistent read
// only when the context requests one (mTypes.WithConsistentRead). The request is recorded and failed
// before it is sent, so no DynamoDB is needed.
func TestGetRepoMetaHonorsConsistentRead(t *testing.T) {
	errStop := errors.New("request recorded")

	var consistent []bool

	record := func(stack *middleware.Stack) error {
		return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("recordGetItem",
			func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler,
			) (middleware.InitializeOutput, middleware.Metadata, error) {
				if input, ok := in.Parameters.(*dynamodb.GetItemInput); ok {
					consistent = append(consistent, aws.ToBool(input.ConsistentRead))
				}

				return middleware.InitializeOutput{}, middleware.Metadata{}, errStop
			}), middleware.Before)
	}

	dwr := &DynamoDB{
		Client: dynamodb.New(dynamodb.Options{
			Region:     "us-east-2",
			APIOptions: []func(*middleware.Stack) error{record},
		}),
		RepoMetaTablename: "RepoMetadataTable",
	}

	_, err := dwr.GetRepoMeta(context.Background(), "repo")
	if !errors.Is(err, errStop) {
		t.Fatalf("expected the recorded request to fail, got %v", err)
	}

	_, err = dwr.GetRepoMeta(mTypes.WithConsistentRead(context.Background()), "repo")
	if !errors.Is(err, errStop) {
		t.Fatalf("expected the recorded request to fail, got %v", err)
	}

	if len(consistent) != 2 || consistent[0] || !consistent[1] {
		t.Fatalf("expected an eventual then a consistent read, got %v", consistent)
	}
}

// TestRepoMetaWritersReadConsistently checks that every method writing a whole RepoMeta back reads it
// with a strongly consistent GetItem first. An eventual read just after a signature or referrer was
// recorded could return the item without it, and writing that copy back would drop the association
// and its share of Size.
func TestRepoMetaWritersReadConsistently(t *testing.T) {
	errStop := errors.New("request recorded")

	const (
		repoMetaTable = "RepoMetadataTable"
		userDataTable = "UserDataTable"
	)

	var repoMetaReads []bool

	record := func(stack *middleware.Stack) error {
		return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("recordGetItem",
			func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler,
			) (middleware.InitializeOutput, middleware.Metadata, error) {
				input, ok := in.Parameters.(*dynamodb.GetItemInput)
				if ok && aws.ToString(input.TableName) == userDataTable {
					// ToggleStarRepo reads the user's data first: answer with no item
					return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{}}, middleware.Metadata{}, nil
				}

				if ok && aws.ToString(input.TableName) == repoMetaTable {
					repoMetaReads = append(repoMetaReads, aws.ToBool(input.ConsistentRead))
				}

				return middleware.InitializeOutput{}, middleware.Metadata{}, errStop
			}), middleware.Before)
	}

	dwr := &DynamoDB{
		Client: dynamodb.New(dynamodb.Options{
			Region:     "us-east-2",
			APIOptions: []func(*middleware.Stack) error{record},
		}),
		RepoMetaTablename: repoMetaTable,
		UserDataTablename: userDataTable,
	}

	userAc := reqCtx.NewUserAccessControl()
	userAc.SetUsername("user")
	userAc.SetGlobPatterns("read", map[string]bool{"repo": true})
	userCtx := userAc.DeriveContext(context.Background())

	writers := map[string]func() error{
		"UpdateStatsOnDownload": func() error { return dwr.UpdateStatsOnDownload("repo", "tag") },
		"SetSignaturesValidity": func() error {
			return dwr.SetSignaturesValidity(context.Background(), "repo", godigest.FromString("manifest"),
				[]mTypes.SignatureLayerValidity{{}})
		},
		"IncrementRepoStars":  func() error { return dwr.IncrementRepoStars("repo") },
		"DecrementRepoStars":  func() error { return dwr.DecrementRepoStars("repo") },
		"ResetRepoReferences": func() error { return dwr.ResetRepoReferences("repo", nil) },
		"ToggleStarRepo": func() error {
			_, err := dwr.ToggleStarRepo(userCtx, "repo")

			return err
		},
	}

	for name, write := range writers {
		repoMetaReads = nil

		if err := write(); !errors.Is(err, errStop) {
			t.Fatalf("%s: expected the recorded request to fail, got %v", name, err)
		}

		if len(repoMetaReads) != 1 || !repoMetaReads[0] {
			t.Fatalf("%s: expected one consistent RepoMeta read, got %v", name, repoMetaReads)
		}
	}
}

func TestRemoveRepoReferences(t *testing.T) {
	const (
		repoMetaTable  = "RepoMeta"
		imageMetaTable = "ImageMeta"
		repoBlobsTable = "RepoBlobs"
	)

	d1 := godigest.FromString("m1")
	d2 := godigest.FromString("m2")
	subject := godigest.FromString("subj")

	marshalBytes := func(msg proto.Message) types.AttributeValue {
		t.Helper()

		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}

		val, err := attributevalue.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}

		return val
	}

	newClient := func(imageItems map[string][]byte, transactCalls *int, updateCalls *int) *DynamoDB {
		repoMetaVal := marshalBytes(&proto_go.RepoMeta{
			Name: "repo",
			Tags: map[string]*proto_go.TagDescriptor{
				"v1": {Digest: d1.String()},
				"v2": {Digest: d2.String()},
			},
			Signatures: map[string]*proto_go.ManifestSignatures{
				subject.String(): {
					Map: map[string]*proto_go.SignaturesInfo{
						"cosign": {List: []*proto_go.SignatureInfo{{SignatureManifestDigest: d1.String()}}},
					},
				},
			},
		})
		repoBlobsVal := marshalBytes(&proto_go.RepoBlobs{Name: "repo"})

		intercept := func(stack *middleware.Stack) error {
			return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("fake-ddb",
				func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (
					middleware.InitializeOutput, middleware.Metadata, error,
				) {
					switch req := in.Parameters.(type) {
					case *dynamodb.GetItemInput:
						tbl := aws.ToString(req.TableName)
						key := req.Key["TableKey"].(*types.AttributeValueMemberS).Value

						switch tbl {
						case repoMetaTable:
							if key == "missing" {
								return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{}}, middleware.Metadata{}, nil
							}

							return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{
								Item: map[string]types.AttributeValue{"RepoMeta": repoMetaVal},
							}}, middleware.Metadata{}, nil
						case repoBlobsTable:
							return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{
								Item: map[string]types.AttributeValue{"RepoBlobsInfo": repoBlobsVal},
							}}, middleware.Metadata{}, nil
						case imageMetaTable:
							raw, ok := imageItems[key]
							if !ok {
								return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{}}, middleware.Metadata{}, nil
							}

							val, err := attributevalue.Marshal(raw)
							if err != nil {
								return middleware.InitializeOutput{}, middleware.Metadata{}, err
							}

							return middleware.InitializeOutput{Result: &dynamodb.GetItemOutput{
								Item: map[string]types.AttributeValue{"ImageMeta": val},
							}}, middleware.Metadata{}, nil
						}
					case *dynamodb.TransactWriteItemsInput:
						*transactCalls++
						if len(req.TransactItems) != 2 {
							t.Fatalf("expected 2 transact items, got %d", len(req.TransactItems))
						}

						return middleware.InitializeOutput{Result: &dynamodb.TransactWriteItemsOutput{}}, middleware.Metadata{}, nil
					case *dynamodb.UpdateItemInput:
						*updateCalls++

						return middleware.InitializeOutput{Result: &dynamodb.UpdateItemOutput{}}, middleware.Metadata{}, nil
					}

					return middleware.InitializeOutput{}, middleware.Metadata{}, errors.New("unexpected request")
				}), middleware.Before)
		}

		return &DynamoDB{
			Client: dynamodb.New(dynamodb.Options{
				Region:     "us-east-2",
				APIOptions: []func(*middleware.Stack) error{intercept},
			}),
			RepoMetaTablename:  repoMetaTable,
			ImageMetaTablename: imageMetaTable,
			RepoBlobsTablename: repoBlobsTable,
			Log:                log.NewTestLogger(),
		}
	}

	validImg, err := proto.Marshal(&proto_go.ImageMeta{})
	if err != nil {
		t.Fatal(err)
	}

	Convey("DynamoDB RemoveRepoReferences skips all writes on strict second-op error", t, func() {
		var transactCalls, updateCalls int

		dwr := newClient(map[string][]byte{
			d1.String(): validImg,
			d2.String(): []byte("not-a-protobuf"),
		}, &transactCalls, &updateCalls)

		err := dwr.RemoveRepoReferences("repo", []mTypes.RepoMetaRemoval{
			{Reference: "v1", ManifestDigest: d1},
			{Reference: "v2", ManifestDigest: d2},
		})
		So(err, ShouldNotBeNil)
		So(transactCalls, ShouldEqual, 0)
		So(updateCalls, ShouldEqual, 0)
	})

	Convey("DynamoDB RemoveRepoReferences commits RepoMeta and RepoBlobs in one transaction", t, func() {
		var transactCalls, updateCalls int

		dwr := newClient(map[string][]byte{
			d1.String(): validImg,
			d2.String(): validImg,
		}, &transactCalls, &updateCalls)

		err := dwr.RemoveRepoReferences("repo", []mTypes.RepoMetaRemoval{
			{Reference: "v1", ManifestDigest: d1},
			{Reference: "v2", ManifestDigest: d2},
		})
		So(err, ShouldBeNil)
		So(transactCalls, ShouldEqual, 1)
		So(updateCalls, ShouldEqual, 0)
	})

	Convey("DynamoDB RemoveRepoReferences writes only RepoMeta for signature-only deletes", t, func() {
		var transactCalls, updateCalls int

		dwr := newClient(nil, &transactCalls, &updateCalls)
		err := dwr.RemoveRepoReferences("repo", []mTypes.RepoMetaRemoval{
			{SubjectDigest: subject, ManifestDigest: d1, SignatureType: "cosign"},
		})
		So(err, ShouldBeNil)
		So(transactCalls, ShouldEqual, 0)
		So(updateCalls, ShouldEqual, 1)
	})

	Convey("DynamoDB RemoveRepoReferences performs zero writes for empty or missing repo", t, func() {
		var transactCalls, updateCalls int

		dwr := newClient(nil, &transactCalls, &updateCalls)
		So(dwr.RemoveRepoReferences("repo", nil), ShouldBeNil)
		So(dwr.RemoveRepoReferences("missing", []mTypes.RepoMetaRemoval{
			{Reference: "v1", ManifestDigest: d1},
		}), ShouldBeNil)
		So(transactCalls, ShouldEqual, 0)
		So(updateCalls, ShouldEqual, 0)
	})
}
