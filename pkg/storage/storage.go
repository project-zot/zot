package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/distribution/distribution/v3/registry/storage/driver/factory"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/config"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/events"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/azure"
	common "zotregistry.dev/zot/v2/pkg/storage/common"
	"zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/gcs"
	"zotregistry.dev/zot/v2/pkg/storage/local"
	"zotregistry.dev/zot/v2/pkg/storage/s3"
	"zotregistry.dev/zot/v2/pkg/storage/sftp"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

func New(config *config.Config, linter common.Lint, metrics monitoring.MetricServer,
	log log.Logger, recorder events.Recorder,
) (StoreController, error) {
	storeController := StoreController{}

	if config.Storage.RootDirectory == "" {
		// we can't proceed without global storage
		log.Error().Err(zerr.ErrImgStoreNotFound).Str("component", "controller").
			Msg("no storage config provided")

		return storeController, zerr.ErrImgStoreNotFound
	}

	// no need to validate hard links work on s3
	if config.Storage.Dedupe && config.Storage.StorageDriver == nil {
		err := local.ValidateHardLink(config.Storage.RootDirectory)
		if err != nil {
			log.Warn().Msg("input storage root directory filesystem does not supports hardlinking," +
				"disabling dedupe functionality")

			config.Storage.Dedupe = false
		}
	}

	var defaultStore storageTypes.ImageStore

	if config.Storage.StorageDriver == nil {
		cacheDriver, err := CreateCacheDatabaseDriver(config.Storage.StorageConfig, log)
		if err != nil {
			return storeController, err
		}

		// false positive lint - linter does not implement Lint method
		//nolint:typecheck,contextcheck
		rootDir := config.Storage.RootDirectory
		defaultStore = local.NewImageStore(rootDir,
			config.Storage.Dedupe, config.Storage.Commit, log, metrics, linter, cacheDriver, config.HTTP.Compat, recorder,
		)
		if defaultStore == nil {
			return storeController, zerr.ErrDefaultImgStoreCreate
		}
	} else {
		storeName := fmt.Sprintf("%v", config.Storage.StorageDriver["name"])
		if storeName != constants.S3StorageDriverName && storeName != constants.GCSStorageDriverName &&
			storeName != constants.AzureStorageDriverName && storeName != constants.SFTPStorageDriverName {
			log.Error().Err(zerr.ErrBadConfig).Str("storageDriver", storeName).
				Msg("unsupported storage driver")

			return storeController, fmt.Errorf("storageDriver '%s' unsupported storage driver: %w",
				storeName, zerr.ErrBadConfig)
		}

		NormalizeRootDirectory(storeName, config.Storage.StorageDriver)

		// Init a Storager from connection string.
		store, err := factory.Create(context.Background(), storeName, config.Storage.StorageDriver)
		if err != nil {
			log.Error().Err(err).Str("rootDir", config.Storage.RootDirectory).Msg("failed to create remote storage service")

			return storeController, err
		}

		rootDir := RootDir(storeName, config.Storage.StorageDriver)

		cacheDriver, err := CreateCacheDatabaseDriver(config.Storage.StorageConfig, log)
		if err != nil {
			return storeController, err
		}

		// false positive lint - linter does not implement Lint method
		//nolint: typecheck,contextcheck
		switch storeName {
		case constants.S3StorageDriverName:
			defaultStore = s3.NewImageStore(rootDir, config.Storage.RootDirectory,
				config.Storage.Dedupe, config.Storage.Commit, log, metrics, linter, store, cacheDriver,
				config.HTTP.Compat, recorder)
		case constants.AzureStorageDriverName:
			defaultStore = azure.NewImageStore(rootDir, config.Storage.RootDirectory,
				config.Storage.Dedupe, config.Storage.Commit, log, metrics, linter, store, cacheDriver,
				config.HTTP.Compat, recorder)
		case constants.SFTPStorageDriverName:
			if sftp.InsecureHostKeyConfigured(config.Storage.StorageDriver) {
				log.Warn().Str("storageDriver", storeName).
					Msg("insecurehostkey is set: sftp host-key verification is disabled")
			}

			defaultStore = sftp.NewImageStore(rootDir, config.Storage.RootDirectory,
				config.Storage.Dedupe, config.Storage.Commit, log, metrics, linter, store, cacheDriver,
				config.HTTP.Compat, recorder)
		default:
			defaultStore = gcs.NewImageStore(rootDir, config.Storage.RootDirectory,
				config.Storage.Dedupe, config.Storage.Commit, log, metrics, linter, store, cacheDriver,
				config.HTTP.Compat, recorder)
		}

		if defaultStore == nil {
			return storeController, zerr.ErrDefaultImgStoreCreate
		}
	}

	storeController.DefaultStore = defaultStore

	if config.Storage.SubPaths != nil {
		if len(config.Storage.SubPaths) > 0 {
			subPaths := config.Storage.SubPaths

			//nolint: contextcheck
			subImageStore, err := getSubStore(config, subPaths, linter, metrics, log, recorder)
			if err != nil {
				log.Error().Err(err).Str("component", "controller").Msg("failed to get sub image store")

				return storeController, err
			}

			storeController.SubStore = subImageStore
		}
	}

	storeController.SyncDownloadDir = config.SyncStagingDownloadDir()

	return storeController, nil
}

func getSubStore(cfg *config.Config, subPaths map[string]config.StorageConfig,
	linter common.Lint, metrics monitoring.MetricServer, log log.Logger, recorder events.Recorder,
) (map[string]storageTypes.ImageStore, error) {
	imgStoreMap := make(map[string]storageTypes.ImageStore, 0)

	subImageStore := make(map[string]storageTypes.ImageStore)

	// creating image store per subpaths
	for route, storageConfig := range subPaths {
		// no need to validate hard links work on s3
		if storageConfig.Dedupe && storageConfig.StorageDriver == nil {
			err := local.ValidateHardLink(storageConfig.RootDirectory)
			if err != nil {
				log.Warn().Msg("input storage root directory filesystem does not supports hardlinking, " +
					"disabling dedupe functionality")

				storageConfig.Dedupe = false
			}
		}

		if storageConfig.StorageDriver == nil {
			// Compare if subpath root dir is same as default root dir
			isSame, _ := config.SameFile(cfg.Storage.RootDirectory, storageConfig.RootDirectory)

			if isSame {
				log.Error().Err(zerr.ErrBadConfig).
					Msg("invalid sub path storage directory, it must be different to the root directory")

				return nil, zerr.ErrBadConfig
			}

			isUnique := true

			// Compare subpath unique files
			for file := range imgStoreMap {
				// We already have image storage for this file
				if compareImageStore(file, storageConfig.RootDirectory) {
					subImageStore[route] = imgStoreMap[file]

					isUnique = false
				}
			}

			// subpath root directory is unique
			// add it to uniqueSubFiles
			// Create a new image store and assign it to imgStoreMap
			if isUnique {
				cacheDriver, err := CreateCacheDatabaseDriver(storageConfig, log)
				if err != nil {
					return nil, err
				}

				rootDir := storageConfig.RootDirectory
				imgStoreMap[storageConfig.RootDirectory] = local.NewImageStore(rootDir,
					storageConfig.Dedupe, storageConfig.Commit, log, metrics, linter, cacheDriver, cfg.HTTP.Compat, recorder,
				)
				if imgStoreMap[storageConfig.RootDirectory] == nil {
					return nil, fmt.Errorf("%w: %s", zerr.ErrSubpathImgStoreCreate, route)
				}

				subImageStore[route] = imgStoreMap[storageConfig.RootDirectory]
			}
		} else {
			storeName := fmt.Sprintf("%v", storageConfig.StorageDriver["name"])
			if storeName != constants.S3StorageDriverName && storeName != constants.GCSStorageDriverName &&
				storeName != constants.AzureStorageDriverName && storeName != constants.SFTPStorageDriverName {
				log.Error().Err(zerr.ErrBadConfig).Str("storageDriver", storeName).
					Msg("unsupported storage driver")

				return nil, fmt.Errorf("storageDriver '%s' unsupported storage driver: %w",
					storeName, zerr.ErrBadConfig)
			}

			NormalizeRootDirectory(storeName, storageConfig.StorageDriver)

			// Init a Storager from connection string.
			store, err := factory.Create(context.Background(), storeName, storageConfig.StorageDriver)
			if err != nil {
				log.Error().Err(err).Str("rootDir", storageConfig.RootDirectory).Msg("failed to create remote storage service")

				return nil, err
			}

			rootDir := RootDir(storeName, storageConfig.StorageDriver)

			cacheDriver, err := CreateCacheDatabaseDriver(storageConfig, log)
			if err != nil {
				// the storage and cache driver settings hold credentials, so log only their names
				log.Error().Err(err).Str("route", route).Str("storageDriver", storeName).
					Interface("cacheDriver", storageConfig.CacheDriver["name"]).
					Msg("failed to create storage driver")

				return nil, err
			}

			// false positive lint - linter does not implement Lint method
			//nolint: typecheck
			switch storeName {
			case constants.S3StorageDriverName:
				subImageStore[route] = s3.NewImageStore(rootDir, storageConfig.RootDirectory,
					storageConfig.Dedupe, storageConfig.Commit, log, metrics, linter, store, cacheDriver, cfg.HTTP.Compat, recorder,
				)
			case constants.AzureStorageDriverName:
				subImageStore[route] = azure.NewImageStore(rootDir, storageConfig.RootDirectory,
					storageConfig.Dedupe, storageConfig.Commit, log, metrics, linter, store, cacheDriver, cfg.HTTP.Compat, recorder,
				)
			case constants.SFTPStorageDriverName:
				if sftp.InsecureHostKeyConfigured(storageConfig.StorageDriver) {
					log.Warn().Str("storageDriver", storeName).Str("route", route).
						Msg("insecurehostkey is set: sftp host-key verification is disabled")
				}

				subImageStore[route] = sftp.NewImageStore(rootDir, storageConfig.RootDirectory,
					storageConfig.Dedupe, storageConfig.Commit, log, metrics, linter, store, cacheDriver, cfg.HTTP.Compat, recorder,
				)
			default:
				subImageStore[route] = gcs.NewImageStore(rootDir, storageConfig.RootDirectory,
					storageConfig.Dedupe, storageConfig.Commit, log, metrics, linter, store, cacheDriver, cfg.HTTP.Compat, recorder,
				)
			}

			if subImageStore[route] == nil {
				return nil, fmt.Errorf("%w: %s", zerr.ErrSubpathImgStoreCreate, route)
			}
		}
	}

	return subImageStore, nil
}

// NormalizeRootDirectory gives the GCS and Azure storage drivers a sensible default
// rootdirectory. Both prefix the rootdirectory internally, and zot's RootDir() returns "/"
// for them, so an unset, empty, or "/" rootdirectory would leave blobs at the bucket/container
// root. This defaults it to "/zot" in those cases. Must be called before factory.Create so the
// upstream driver receives the prefix. Other drivers (e.g. S3) are not affected.
func NormalizeRootDirectory(storeName string, driverParams map[string]any) {
	// GCS and Azure are modern drivers that prefix rootdirectory internally, so give them a
	// sane default prefix instead of leaving everything at the storage root.
	if storeName != constants.GCSStorageDriverName && storeName != constants.AzureStorageDriverName {
		return
	}

	rd, ok := driverParams["rootdirectory"]
	if !ok || rd == nil || fmt.Sprintf("%v", rd) == "" || fmt.Sprintf("%v", rd) == "/" {
		driverParams["rootdirectory"] = "/zot"
	}
}

// RootDir returns the rootDir to use for a remote (S3/GCS) ImageStore.
//
// The upstream storage driver receives storageDriver["rootdirectory"] via factory.Create and
// prefixes it internally (S3: s3Path, GCS: pathToKey). If ImageStore.rootDir also contains
// the same prefix, every path gets double-prefixed (e.g. "zot/zot/repo/...").
//
// For S3: preserve the old behavior for backward compatibility — existing deployments
// have data stored under double-prefixed keys.
//
// For GCS/Azure: use "/" to avoid double-prefixing (new driver in 2.1.15, no legacy data).
func RootDir(storeName string, driverParams map[string]any) string {
	if storeName == constants.S3StorageDriverName && driverParams["rootdirectory"] != nil {
		return fmt.Sprintf("%v", driverParams["rootdirectory"])
	}

	return "/"
}

func compareImageStore(root1, root2 string) bool {
	isSameFile, err := config.SameFile(root1, root2)
	if err != nil {
		// This error is path error that means either of root directory doesn't exist, in that case do string match
		return strings.EqualFold(root1, root2)
	}

	return isSameFile
}

// CheckIsImageSignature checks if the given image (repo:tag) represents a signature. The function
// returns:
//
// - bool: if the image is a signature or not
//
// - string: the type of signature
//
// - string: the digest of the image it signs
//
// - error: any errors that occur.
func CheckIsImageSignature(repoName string, manifestBlob []byte, reference string,
) (bool, string, godigest.Digest, error) {
	var manifestContent ispec.Manifest

	err := json.Unmarshal(manifestBlob, &manifestContent)
	if err != nil {
		return false, "", "", err
	}

	manifestArtifactType := zcommon.GetManifestArtifactType(manifestContent)

	// check notation signature
	if manifestArtifactType == zcommon.ArtifactTypeNotation && manifestContent.Subject != nil {
		return true, NotationType, manifestContent.Subject.Digest, nil
	}

	// check cosign signature (OCI 1.1 support)
	if zcommon.IsCosignSignatureArtifact(manifestArtifactType, manifestContent.Annotations) &&
		manifestContent.Subject != nil {
		return true, CosignType, manifestContent.Subject.Digest, nil
	}

	if tag := reference; zcommon.IsCosignSignature(reference) {
		// IsCosignSignature matches only "sha256-<64 hex>.sig", so the slice below is in bounds and valid.
		prefixLen := len("sha256-")
		digestLen := 64

		signedImageManifestDigestEncoded := tag[prefixLen : prefixLen+digestLen]

		signedImageManifestDigest := godigest.NewDigestFromEncoded(godigest.SHA256,
			signedImageManifestDigestEncoded)

		return true, CosignType, signedImageManifestDigest, nil
	}

	return false, "", "", nil
}
