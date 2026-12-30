//go:build sync

package sync

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	godigest "github.com/opencontainers/go-digest"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/config"
	"github.com/regclient/regclient/scheme/reg"
	"github.com/regclient/regclient/types/blob"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/mediatype"
	"github.com/regclient/regclient/types/platform"
	"github.com/regclient/regclient/types/ref"
	"golang.org/x/sync/singleflight"

	zerr "zotregistry.dev/zot/v2/errors"
	zconfig "zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/cluster"
	"zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	syncconf "zotregistry.dev/zot/v2/pkg/extensions/config/sync"
	syncConstants "zotregistry.dev/zot/v2/pkg/extensions/sync/constants"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	"zotregistry.dev/zot/v2/pkg/storage"
)

const (
	defaultExpireMinutes = 30 * time.Minute
)

// copyStrategy selects how a single ensure copies remote content into the temp layout.
type copyStrategy int

const (
	// copySparseIndex stores indexes/lists as the root manifest only (no child recursion).
	// Image manifests still copy config + layers via a full ImageCopy.
	copySparseIndex copyStrategy = iota
	// copyDigestComplete copies an image manifest with config + layers (full ImageCopy).
	copyDigestComplete
)

// syncImageOptions configures a leaf syncImage/ensureImage call.
type syncImageOptions struct {
	WithReferrers bool
	Strategy      copyStrategy
	// SkipOnlySigned skips the OnlySigned gate. Used for digest ensures of children
	// under an index whose tag was already verified (periodic), and for on-demand
	// digest pulls (content-addressed follow-ups; see onlySigned docs).
	SkipOnlySigned bool
	// TagContentDigest, when set, is the upstream content digest already resolved for a
	// mutable tag. syncImage uses it instead of re-resolving the tag so parent copy
	// and child expansion stay on the same index.
	TagContentDigest godigest.Digest
	// MediaType, when set with TagContentDigest, skips HeadManifest in syncImage.
	MediaType string
	// FeedStreams installs the hook that feeds repo:reference's staged streams. Only
	// SyncImageForStream sets it: any other sync (periodic, another registry, a moved tag) could
	// feed bytes of a different manifest than the one served.
	FeedStreams bool
	// ManifestCheckTimeout, when positive, bounds the upstream request that resolves the
	// reference (see RegistryConfig.ManifestCheckTimeout). Only on-demand SyncImage sets it; it
	// is the same for every on-demand flight of a service, so it is not part of imageFlightKey.
	ManifestCheckTimeout time.Duration
}

type BaseService struct {
	config           syncconf.RegistryConfig
	credentials      syncconf.CredentialsFile
	credentialHelper CredentialHelper
	remote           Remote
	destination      Destination
	clusterConfig    *zconfig.ClusterConfig
	contentManager   ContentManager
	storeController  storage.StoreController
	metaDB           mTypes.MetaDB
	repositories     []string
	rc               *regclient.RegClient
	hosts            []config.Host
	tagsCache        *tagsCache
	checkTracker     *manifestCheckTracker
	// imageFlight dedupes concurrent ensures of the same
	// localRepo+remoteRepo+reference+opts (shared by on-demand SyncImage and periodic
	// SyncRepo index/child ensures).
	imageFlight   singleflight.Group
	streamManager StreamManager
	// priorityRC is a second client with its own per-host throttle, for downloads of streamed
	// blobs a client is waiting on. Nil unless the registry streams.
	priorityRC *regclient.RegClient

	clientLock sync.RWMutex
	log        log.Logger

	// credentialsFilepath is the file-based credentials file, set only when no credential
	// helper is configured.
	credentialsFilepath string
	// credentialsFileInfo fingerprints credentialsFilepath as of its last load, so
	// refreshRegistryTemporaryCredentials can tell when the file changed on disk. Nil while
	// the file does not exist. Guarded by clientLock.
	credentialsFileInfo os.FileInfo
}

func New(
	config syncconf.RegistryConfig,
	credentialsFilepath string,
	clusterConfig *zconfig.ClusterConfig,
	tmpDir string,
	storeController storage.StoreController,
	streamManager StreamManager,
	metadb mTypes.MetaDB,
	log log.Logger,
) (*BaseService, error) {
	service := &BaseService{}

	service.config = config
	service.log = log
	service.metaDB = metadb
	service.contentManager = NewContentManager(config.Content, log)
	service.storeController = storeController
	service.streamManager = streamManager
	service.tagsCache = newTagsCache(defaultExpireMinutes)

	if config.ManifestCheckInterval > 0 {
		service.checkTracker = newManifestCheckTracker(config.ManifestCheckInterval)
	}

	var err error

	var credentialsFile syncconf.CredentialsFile

	if service.config.CredentialHelper == "" && credentialsFilepath != "" {
		// Only load credentials from file if CredentialHelper is not set
		log.Info().Msgf("using file-based credentials because CredentialHelper is not set")

		// Fingerprint the file before reading it, whether or not it loads: a missing or invalid
		// file is only retried when it changes, and a file replaced during the read is picked up
		// by the next sync operation.
		info := statOrNil(credentialsFilepath)

		credentialsFile, err = getFileCredentials(credentialsFilepath)
		if err != nil {
			log.Error().
				Str("errortype", common.TypeOf(err)).
				Str("path", credentialsFilepath).
				Err(err).
				Msg("couldn't get registry credentials from configured path")
		}
		service.credentialHelper = nil
		service.credentials = credentialsFile
		service.credentialsFilepath = credentialsFilepath
		service.credentialsFileInfo = info
	} else if service.config.CredentialHelper != "" {
		log.Info().Msgf("using credentials helper, because CredentialHelper is set to %s", service.config.CredentialHelper)

		switch service.config.CredentialHelper {
		case "ecr":
			// Logic to fetch credentials for ECR
			log.Info().Msg("fetch the credentials using AWS ECR Auth Token.")
			service.credentialHelper = NewECRCredentialHelper(log, GetECRCredentials)

			creds, err := service.credentialHelper.GetCredentials(service.config.URLs)
			if err != nil {
				log.Error().Err(err).Msg("failed to retrieve credentials using ECR credentials helper.")
			}
			service.credentials = creds
		case "gcp":
			// Logic to fetch an access token from the Google application default credentials.
			log.Info().Msg("fetch the credentials using Google application default credentials.")
			service.credentialHelper = NewGCPCredentialHelper(log, GetGCPTokenSource)

			creds, err := service.credentialHelper.GetCredentials(service.config.URLs)
			if err != nil {
				log.Error().Err(err).Msg("failed to retrieve credentials using GCP credentials helper.")
			}
			service.credentials = creds
		case "oauth2":
			// Logic to fetch credentials by exchanging a JWT assertion for an access token.
			log.Info().Msg("fetch the credentials using OAuth2 JWT assertion exchange.")

			oauth2Config, err := syncconf.OAuth2HelperConfigFromMap(service.config.Oauth2CredentialHelper)
			if err != nil {
				log.Error().Err(err).Msg("failed to parse the OAuth2 credentials helper config.")
				service.config.CredentialHelper = ""

				break
			}

			credentialHelper, err := NewOAuth2CredentialHelper(log, oauth2Config)
			if err != nil {
				log.Error().Err(err).Msg("failed to create OAuth2 credentials helper.")
				service.config.CredentialHelper = ""

				break
			}

			service.credentialHelper = credentialHelper

			creds, err := service.credentialHelper.GetCredentials(service.config.URLs)
			if err != nil {
				log.Error().Err(err).Msg("failed to retrieve credentials using OAuth2 credentials helper.")
			}
			service.credentials = creds
		default:
			log.Warn().Msgf("unsupported CredentialHelper: %s", service.config.CredentialHelper)
			service.config.CredentialHelper = ""
		}
	}

	// load the cluster config into the object
	// can be nil if the user did not configure cluster config
	service.clusterConfig = clusterConfig

	service.contentManager = NewContentManager(config.Content, log)

	if len(tmpDir) == 0 {
		// first it will sync in tmpDir then it will move everything into local ImageStore
		service.destination = NewDestinationRegistry(storeController, storeController, metadb, log)
	} else {
		// first it will sync under /rootDir/reponame/.sync/ then it will move everything into local ImageStore
		service.destination = NewDestinationRegistry(
			storeController,
			storage.StoreController{
				DefaultStore: getImageStore(tmpDir, log),
			},
			metadb,
			log,
		)
	}

	service.storeController = storeController

	err = service.init()
	if err != nil {
		log.Err(err).Msg("failed to initialize sync client")

		return nil, err
	}

	return service, nil
}

func (service *BaseService) init() error {
	service.clientLock.Lock()
	defer service.clientLock.Unlock()

	return service.initClient()
}

// newClientFn builds a registry client; it is a variable so the tests can make one of the
// builds in a rebuild fail, since both builds read the same inputs and nothing else sets
// them apart.
//
//nolint:gochecknoglobals // test seam, replaced and restored by the local package tests
var newClientFn = newClient

// initClient rebuilds the registry clients from the current credentials, and replaces the
// working set only once all of them are built.
// Caller must hold clientLock for writing.
func (service *BaseService) initClient() error {
	client, hosts, err := newClientFn(service.config, service.credentials, service.log)
	if err != nil {
		service.log.Err(err).Msg("failed to create registry client")

		return err
	}

	// Build the priority client, when streaming, before replacing the main one: a failure
	// then leaves every client as it was.
	var priorityClient *regclient.RegClient

	if service.config.IsStreamEnabled() {
		priorityClient, _, err = newClientFn(service.config, service.credentials, service.log)
		if err != nil {
			service.log.Err(err).Msg("failed to create priority registry client")

			return err
		}
	}

	service.rc = client
	service.hosts = hosts
	service.priorityRC = priorityClient

	service.remote = NewRemoteRegistry(
		service.rc,
		service.hosts,
		service.log,
	)

	return nil
}

// reloadFileCredentials re-reads the credentials file when it changed on disk since it was
// last loaded, and rebuilds the registry client with the new credentials. A file that
// cannot be read or parsed leaves the previous credentials in use; its new fingerprint is
// still recorded, so the next attempt waits for the file to change again rather than
// retrying on every sync operation. When the client cannot be rebuilt, the previous
// credentials and clients stay in use and the fingerprint is forgotten instead, so the
// next sync operation tries again without waiting for a change.
func (service *BaseService) reloadFileCredentials() error {
	// Fast path: skip the write lock and client reinit when the file did not change.
	service.clientLock.RLock()
	changed := fileChanged(service.credentialsFilepath, service.credentialsFileInfo)
	service.clientLock.RUnlock()

	if !changed {
		return nil
	}

	service.clientLock.Lock()
	defer service.clientLock.Unlock()

	// Re-check under the write lock: another refresher may have won the race.
	if !fileChanged(service.credentialsFilepath, service.credentialsFileInfo) {
		return nil
	}

	// Fingerprint before reading, so a replacement landing mid-read is re-detected next time.
	info := statOrNil(service.credentialsFilepath)

	credentialsFile, err := getFileCredentials(service.credentialsFilepath)
	service.credentialsFileInfo = info

	if err != nil {
		service.log.Error().
			Str("errortype", common.TypeOf(err)).
			Str("path", service.credentialsFilepath).
			Err(err).
			Msg("couldn't reload registry credentials from configured path, keeping previous credentials")

		return nil
	}

	service.log.Info().Str("path", service.credentialsFilepath).
		Msg("reloaded the upstream remote registry credentials from file")

	previousCredentials := service.credentials
	service.credentials = credentialsFile

	// Reinitialize regclient with new credentials
	if err := service.initClient(); err != nil {
		// initClient leaves the clients as they were, so put the credentials back with
		// them. The file must not count as loaded: forget its fingerprint to try again
		// at the next sync operation.
		service.credentials = previousCredentials
		service.credentialsFileInfo = nil

		return err
	}

	return nil
}

// refreshRegistryTemporaryCredentials refreshes the temporary credentials for the registry if necessary.
// It checks whether a CredentialHelper is configured and if the current credentials have expired.
// If the credentials are expired, it attempts to refresh them and updates the service configuration.
// For file-based credentials, it reloads the credentials file when it changed on disk.
func (service *BaseService) refreshRegistryTemporaryCredentials() error {
	if service.credentialsFilepath != "" && service.credentialHelper == nil {
		return service.reloadFileCredentials()
	}

	// Exit early if no CredentialHelper is configured.
	if service.config.CredentialHelper == "" || service.credentialHelper == nil {
		return nil
	}

	// Fast path: skip the write lock and client reinit when nothing has expired.
	service.clientLock.RLock()
	needsRefresh := false

	for _, host := range service.hosts {
		if !service.credentialHelper.AreCredentialsValid(host.Hostname) {
			needsRefresh = true

			break
		}
	}

	service.clientLock.RUnlock()

	if !needsRefresh {
		return nil
	}

	service.clientLock.Lock()
	defer service.clientLock.Unlock()

	credentialsUpdated := false

	for _, host := range service.hosts {
		// Re-check under the write lock: another refresher may have won the race.
		if service.credentialHelper.AreCredentialsValid(host.Hostname) {
			continue
		}

		// Attempt to refresh the credentials using the CredentialHelper.
		credentials, err := service.credentialHelper.RefreshCredentials(host.Hostname)
		if err != nil {
			service.log.Error().
				Err(err).
				Str("url", host.Hostname).
				Msg("failed to refresh the credentials")

			continue
		}

		service.log.Info().
			Str("url", host.Hostname).
			Msg("refreshing the upstream remote registry credentials")

		// Update the service's credentials map with the new set of credentials.
		service.credentials[host.Hostname] = credentials
		credentialsUpdated = true
	}

	if !credentialsUpdated {
		return nil
	}

	// Reinitialize regclient with new credentials
	return service.initClient()
}

// remoteHostName returns the primary remote hostname under clientLock so callers do not
// race with credential refresh replacing service.remote in initClient.
func (service *BaseService) remoteHostName() string {
	service.clientLock.RLock()
	defer service.clientLock.RUnlock()

	return service.remote.GetHostName()
}

func (service *BaseService) CanRetryOnError() bool {
	if service.config.MaxRetries != nil && *service.config.MaxRetries > 0 {
		return true
	}

	return false
}

// IsStreamingForRepo reports whether Stream is on and this registry syncs repo.
func (service *BaseService) IsStreamingForRepo(repo string) bool {
	return service.config.IsStreamEnabled() && service.syncsLocalRepo(repo)
}

// isRepoExcluded reports whether the local repo matches one of this registry's exclude patterns.
func (service *BaseService) isRepoExcluded(repo string) bool {
	return isRepoExcluded(repo, service.config.Exclude, service.log)
}

// syncsLocalRepo reports whether this registry syncs the local repo: it is not excluded, and it
// matches the content rules, if any.
func (service *BaseService) syncsLocalRepo(repo string) bool {
	if service.isRepoExcluded(repo) {
		return false
	}

	return len(service.config.Content) == 0 || service.contentManager.GetContentByLocalRepo(repo) != nil
}

// getRemoteRepo returns the upstream name of the local repo, or "" when this registry doesn't sync
// it, because it is excluded or doesn't match the content rules.
func (service *BaseService) getRemoteRepo(repo string) string {
	if service.isRepoExcluded(repo) {
		return ""
	}

	if len(service.config.Content) == 0 {
		return repo
	}

	return service.contentManager.GetRepoSource(repo)
}

// IsImageLocal reports whether repo:reference is already committed locally at digest. A missing
// repo or manifest is (false, nil); any other storage error is returned.
func (service *BaseService) IsImageLocal(repo, reference string, digest godigest.Digest) (bool, error) {
	return service.destination.CanSkipImage(repo, reference, digest)
}

// ShouldCheckUpstream reports whether an upstream manifest check is due for repo:reference.
// The answers of all registries are combined, and a false from any of them skips the check.
//   - manifestCheckInterval is 0 (default): always true, so every on-demand request is
//     validated against upstream.
//   - manifestCheckInterval is positive: false while a successful check of repo:reference
//     is more recent than the interval.
//   - manifestCheckInterval is negative: false when this registry syncs repo, so a stored
//     reference is served without contacting upstream. True when repo is excluded or its
//     content rules don't match repo, so a registry that doesn't serve repo can't skip the
//     check for the registries that do. The tracker is not used.
func (service *BaseService) ShouldCheckUpstream(repo, reference string) bool {
	if service.config.ManifestCheckInterval < 0 {
		return !service.syncsLocalRepo(repo)
	}

	if service.checkTracker == nil {
		return true
	}

	return service.checkTracker.ShouldCheckUpstream(repo, reference)
}

// IsOnDemandInBackgroundForRepo reports whether this registry should use
// on-demand-in-background sync for the given local repo (exclude and content filters apply
// when configured).
func (service *BaseService) IsOnDemandInBackgroundForRepo(repo string) bool {
	if !service.config.IsOnDemandInBackgroundEnabled() || !service.config.OnDemand {
		return false
	}

	return service.syncsLocalRepo(repo)
}

// markUpstreamChecked records a successful upstream check, so that subsequent on-demand
// requests for the same reference can be served locally until the interval elapses.
func (service *BaseService) markUpstreamChecked(repo, reference string) {
	if service.checkTracker == nil {
		return
	}

	service.checkTracker.MarkChecked(repo, reference)
}

// withManifestCheckTimeout bounds ctx by timeout when it is positive (see
// RegistryConfig.ManifestCheckTimeout), and returns ctx unchanged otherwise.
func withManifestCheckTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}

	return context.WithTimeout(ctx, timeout)
}

// logManifestCheckTimeout logs that a failed upstream manifest request ran out of
// manifestCheckTimeout: checkCtx's deadline fired while ctx, the sync's own context, is not done.
// Caller must hold clientLock for reading (it reads service.remote directly, as taking the
// read lock again could deadlock against a waiting credential refresh).
func (service *BaseService) logManifestCheckTimeout(ctx, checkCtx context.Context, reference string) {
	if ctx.Err() != nil || !errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
		return
	}

	service.log.Warn().Str("remote", service.remote.GetHostName()).Str("reference", reference).
		Dur("manifestCheckTimeout", service.config.ManifestCheckTimeout).
		Msg("upstream did not answer the manifest request within the manifest check timeout")
}

func (service *BaseService) GetSyncTimeout() time.Duration {
	if service.config.SyncTimeout == 0 {
		return syncConstants.DefaultSyncTimeout
	}

	return service.config.SyncTimeout
}

func (service *BaseService) getNextRepoFromCatalog(lastRepo string) string {
	var found bool

	var nextRepo string

	for _, repo := range service.repositories {
		if lastRepo == "" {
			nextRepo = repo

			break
		}

		if repo == lastRepo {
			found = true

			continue
		}

		if found {
			nextRepo = repo

			break
		}
	}

	return nextRepo
}

func (service *BaseService) GetNextRepo(lastRepo string) (string, error) {
	var err error

	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	if len(service.repositories) == 0 {
		service.clientLock.RLock()
		service.repositories, err = service.remote.GetRepositories(context.Background())
		service.clientLock.RUnlock()

		if err != nil {
			service.log.Error().Str("errorType", common.TypeOf(err)).Str("remote registry", service.remoteHostName()).
				Err(err).Msg("error while getting repositories from remote registry")

			return "", err
		}
	}

	var matches bool

	for !matches {
		lastRepo = service.getNextRepoFromCatalog(lastRepo)
		if lastRepo == "" {
			break
		}

		if service.clusterConfig != nil {
			targetIdx, targetMember := cluster.ComputeTargetMember(
				service.clusterConfig.HashKey, service.clusterConfig.Members, lastRepo)

			// if the target index does not match with the local socket index,
			// then the local instance is not responsible for syncing the repo and should skip the sync
			if targetIdx != service.clusterConfig.Proxy.LocalMemberClusterSocketIndex {
				service.log.Debug().
					Str(constants.RepositoryLogKey, lastRepo).
					Str("targetMemberIndex", strconv.FormatUint(targetIdx, 10)).
					Str("targetMember", targetMember).
					Msg("skipping sync of repo not managed by local instance")

				continue
			}
		}

		matches = service.contentManager.MatchesContent(lastRepo)
		if matches && service.isRepoExcluded(service.contentManager.GetRepoDestination(lastRepo)) {
			service.log.Debug().Str(constants.RepositoryLogKey, lastRepo).
				Msg("skipping sync of repo excluded by the sync config")

			matches = false
		}
	}

	return lastRepo, nil
}

// FetchManifest fetches only repo:reference's manifest from upstream, storing nothing (an index's
// children are fetched when a client pulls them). It applies SyncImage's content and OnlySigned
// checks, so streaming never serves what a plain sync would refuse.
func (service *BaseService) FetchManifest(ctx context.Context, repo, reference string) (manifest.Manifest, error) {
	remoteURL := service.remoteHostName()

	remoteRepo := service.getRemoteRepo(repo)
	if remoteRepo == "" {
		service.log.Debug().Str("remote", remoteURL).Str("repo", repo).Str("reference", reference).
			Msg("will not sync image, filtered out by content or exclude rules")

		return nil, zerr.ErrSyncImageFilteredOut
	}

	service.log.Info().Str("remote", remoteURL).Str("repo", repo).Str("reference", reference).
		Msg("sync: fetching manifest for stream")

	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against - same pattern as SyncReferrers. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	service.clientLock.RLock()
	defer service.clientLock.RUnlock()

	remoteImageRef, err := service.remote.GetImageReference(remoteRepo, reference)
	if err != nil {
		return nil, err
	}

	fetchCtx, cancel := withManifestCheckTimeout(ctx, service.config.ManifestCheckTimeout)
	fetchedManifest, err := service.rc.ManifestGet(fetchCtx, remoteImageRef)

	cancel()

	if err != nil {
		service.logManifestCheckTimeout(ctx, fetchCtx, remoteImageRef.CommonName())

		return nil, err
	}

	if err := service.rejectUnsupportedRootMedia(remoteRepo, reference,
		fetchedManifest.GetDescriptor().MediaType); err != nil {
		return nil, err
	}

	// As in SyncImage: signatures cover an index, not its children, so digest pulls skip the check.
	_, digestParseErr := godigest.Parse(reference)

	// Check the fetched digest, not the tag, which may have moved since ManifestGet.
	remoteImageRef = remoteImageRef.SetDigest(fetchedManifest.GetDescriptor().Digest.String())

	if err := service.enforceOnlySigned(ctx, remoteRepo, reference, remoteImageRef,
		fetchedManifest.GetDescriptor().Digest, nil, digestParseErr == nil); err != nil {
		return nil, err
	}

	// No markUpstreamChecked: nothing is committed yet, and a failed sync must retry upstream.
	return fetchedManifest, nil
}

// SyncImage on demand.
func (service *BaseService) SyncImage(ctx context.Context, repo, reference string) error {
	// Content and exclude rules are local config — apply them before credential refresh or upstream I/O.
	remoteRepo := service.getRemoteRepo(repo)
	if remoteRepo == "" {
		service.log.Debug().Str("remote", service.remoteHostName()).Str("repo", repo).Str("reference", reference).
			Msg("will not sync image, filtered out by content or exclude rules")

		return zerr.ErrSyncImageFilteredOut
	}

	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	service.log.Info().Str("remote", service.remoteHostName()).Str("repo", repo).Str("reference", reference).
		Msg("sync: syncing image")

	opts := syncImageOptions{
		WithReferrers: false,
		// Always sparse for on-demand (any tag/digest): indexes copy root only;
		// image manifests still get config+layers via full ImageCopy.
		Strategy:             copySparseIndex,
		ManifestCheckTimeout: service.config.ManifestCheckTimeout,
	}

	// Multi-arch signatures cover the index, not each platform child. Digest pulls skip
	// OnlySigned so tag→digest client flows work; tags still enforce signatures.
	if _, parseErr := godigest.Parse(reference); parseErr == nil {
		opts.SkipOnlySigned = true
	}

	if err := service.ensureImage(ctx, repo, remoteRepo, reference, nil, opts); err != nil {
		return err
	}

	service.markUpstreamChecked(repo, reference)

	return nil
}

// SyncImageForStream is SyncImage with the remote fetch pinned to digest instead of re-resolving
// tag, feeding repo:tag's staged streams as it copies (see StreamSyncer). The result is still
// committed under tag.
func (service *BaseService) SyncImageForStream(ctx context.Context, repo, tag string, digest godigest.Digest) error {
	// Content and exclude rules are local config — apply them before credential refresh or upstream I/O.
	remoteRepo := service.getRemoteRepo(repo)
	if remoteRepo == "" {
		service.log.Debug().Str("remote", service.remoteHostName()).Str("repo", repo).Str("reference", tag).
			Msg("will not sync image, filtered out by content or exclude rules")

		return zerr.ErrSyncImageFilteredOut
	}

	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	service.log.Info().Str("remote", service.remoteHostName()).Str("repo", repo).Str("reference", tag).
		Str("digest", digest.String()).Msg("sync: syncing image pinned to digest")

	opts := syncImageOptions{
		WithReferrers: false,
		// Always sparse for on-demand (any tag/digest): indexes copy root only;
		// image manifests still get config+layers via full ImageCopy.
		Strategy:         copySparseIndex,
		TagContentDigest: digest,
		FeedStreams:      true,
	}

	// Multi-arch signatures cover the index, not each platform child. Digest pulls skip
	// OnlySigned so tag→digest client flows work; tags still enforce signatures.
	if _, parseErr := godigest.Parse(tag); parseErr == nil {
		opts.SkipOnlySigned = true
	}

	if err := service.ensureImage(ctx, repo, remoteRepo, tag, nil, opts); err != nil {
		return err
	}

	service.markUpstreamChecked(repo, tag)

	return nil
}

func (service *BaseService) SyncReferrers(ctx context.Context, repo string,
	subjectDigestStr string, referenceTypes []string,
) error {
	// Content and exclude rules are local config — apply them before credential refresh or upstream I/O.
	remoteRepo := service.getRemoteRepo(repo)
	if remoteRepo == "" {
		service.log.Debug().Str("remote", service.remoteHostName()).Str("repository", repo).
			Str("subject", subjectDigestStr).Interface("reference types", referenceTypes).
			Msg("will not sync reference for image, filtered out by content or exclude rules")

		return zerr.ErrSyncImageFilteredOut
	}

	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	service.log.Info().Str("remote", service.remoteHostName()).Str("repository", repo).Str("subject", subjectDigestStr).
		Interface("reference types", referenceTypes).Msg("syncing reference for image")

	var tags []string
	if service.config.ShouldSyncLegacyCosignTags() {
		var err error
		tags, err = service.getTags(ctx, remoteRepo, false)
		if err != nil {
			service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
				Err(err).Msg("error while getting tags for repo")

			return err
		}
	}

	localImageRef, err := service.destination.GetImageReference(repo, subjectDigestStr)
	if err != nil {
		service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
			Str("repo", repo).Str("reference", subjectDigestStr).Msg("failed to get a local image reference")

		return err
	}

	err = func() error {
		service.clientLock.RLock()
		defer service.clientLock.RUnlock()

		remoteImageRef, err := service.remote.GetImageReference(remoteRepo, subjectDigestStr)
		if err != nil {
			service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
				Str("repository", remoteRepo).Str("reference", subjectDigestStr).Msg("couldn't get a remote image reference")

			return err
		}

		if err := service.syncReferrers(ctx, tags, repo, remoteRepo, localImageRef, remoteImageRef, false); err != nil {
			service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
				Str("repo", repo).Str("reference", subjectDigestStr).Msg("failed to sync referrers")

			return err
		}

		return nil
	}()
	if err != nil {
		return err
	}

	// Commit outside clientLock so credential refresh is not blocked on local I/O.
	err = service.destination.CommitAll(repo, localImageRef)
	if err != nil {
		service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
			Err(err).Msg("failed to commit image")

		return err
	}

	return nil
}

// SyncRepo syncs repo periodically.
func (service *BaseService) SyncRepo(ctx context.Context, repo string) error {
	/* Refresh before taking the read lock: a refresh reinitializes the client under the
	write lock, which a held read lock would deadlock against. */
	if err := service.refreshRegistryTemporaryCredentials(); err != nil {
		service.log.Error().Err(err).Msg("failed to refresh credentials")
	}

	service.log.Info().Str("repo", repo).Str("registry", service.remoteHostName()).
		Msg("sync: syncing repo")

	var err error

	var tags []string

	tags, err = service.getTags(ctx, repo, true)
	if err != nil {
		service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
			Err(err).Msg("error while getting tags for repo")

		return err
	}

	// filter tags
	tags, err = service.contentManager.FilterTags(repo, tags)
	if err != nil {
		return err
	}

	service.log.Info().Str("repo", repo).Msgf("sync: syncing tags %v", tags)

	// apply content.destination rule
	localRepo := service.contentManager.GetRepoDestination(repo)

	for _, tag := range tags {
		if common.IsContextDone(ctx) {
			return ctx.Err()
		}

		// skip cosign tags here; they are synced via syncReferrers in syncImage.
		if common.IsCosignTag(tag) {
			continue
		}

		// Resolve the mutable tag once so parent copy and child expansion use the same
		// index digest even if the upstream tag moves mid-sync. Pass media type through
		// so syncImage does not HeadManifest again.
		service.clientLock.RLock()
		tagContentDigest, mediaType, err := service.remote.HeadManifest(ctx, repo, tag)
		service.clientLock.RUnlock()

		if err != nil {
			service.log.Error().Err(err).Str("repository", repo).Str("reference", tag).
				Msg("failed to get upstream image manifest details")

			if isSkippableSyncImageErr(err) || isUnresolvedRemoteManifestErr(err) {
				continue
			}

			service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
				Str("tag", tag).Err(err).Msg("error while resolving tag for periodic sync")

			return err
		}

		// Sparse index (or single image) first, then ensure allowlisted / all child digests.
		err = service.ensureImage(ctx, localRepo, repo, tag, tags, syncImageOptions{
			WithReferrers:    true,
			Strategy:         copySparseIndex,
			TagContentDigest: tagContentDigest,
			MediaType:        mediaType,
		})
		if err != nil {
			if isSkippableSyncImageErr(err) {
				continue
			}

			service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
				Err(err).Msg("error while syncing tags for repo")

			return err
		}

		// Child expansion is only for indexes/lists. Single-arch manifests are already
		// fully copied above; skipping avoids a redundant GetManifestList ManifestGet.
		if !compat.IsImageIndexMediaType(mediaType) {
			service.markUpstreamChecked(localRepo, tag)

			continue
		}

		children, err := expandIndexChildren(tagContentDigest.String(), func(ref string) ([]childToSync, error) {
			return service.filterChildrenToSync(ctx, repo, ref)
		})
		if err != nil {
			if isSkippableSyncImageErr(err) {
				continue
			}

			service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).Str("tag", tag).
				Err(err).Msg("error while listing platform children for periodic sync")

			return err
		}

		for _, child := range children {
			if common.IsContextDone(ctx) {
				return ctx.Err()
			}

			// Parent tag ensure above already enforced OnlySigned on the index/image.
			// Pass digest + mediaType from the parent descriptor so syncImage skips
			// a redundant HeadManifestRef per selected child.
			err = service.ensureImage(ctx, localRepo, repo, child.digest, tags, child.ensureOpts())
			if err != nil {
				if isSkippableSyncImageErr(err) {
					continue
				}

				service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", repo).
					Str("tag", tag).Str("child", child.digest).
					Err(err).Msg("error while syncing platform child for repo")

				return err
			}
		}

		// periodic sync just validated this tag against upstream, so on-demand requests
		// arriving right after do not need to check it again.
		service.markUpstreamChecked(localRepo, tag)
	}

	service.log.Info().Str("repo", repo).Msg("sync: finished syncing repo")

	return nil
}

// isSkippableSyncImageErr reports whether err should not fail periodic SyncRepo
// (skip tag / continue) and should not spawn on-demand background retries
// (try the next configured registry instead).
func isSkippableSyncImageErr(err error) bool {
	return errors.Is(err, zerr.ErrSyncImageNotSigned) ||
		errors.Is(err, zerr.ErrSyncDockerCompatRequired) ||
		errors.Is(err, zerr.ErrUnauthorizedAccess) ||
		errors.Is(err, zerr.ErrMediaTypeNotSupported) ||
		errors.Is(err, zerr.ErrManifestNotFound) ||
		errors.Is(err, zerr.ErrRepoNotFound) ||
		errors.Is(err, zerr.ErrSyncImageFilteredOut)
}

type childToSync struct {
	digest    string
	mediaType string
	strategy  copyStrategy
}

// ensureOpts builds syncImageOptions for a periodic child ensure: digest and mediaType
// are already known from the parent descriptor, and OnlySigned was checked on the tag.
func (c childToSync) ensureOpts() syncImageOptions {
	return syncImageOptions{
		Strategy:         c.strategy,
		SkipOnlySigned:   true,
		TagContentDigest: godigest.Digest(c.digest),
		MediaType:        c.mediaType,
	}
}

// expandIndexChildren walks selected children breadth-first. getChildren lists one level
// (filterChildrenToSync in production). Nested index children are enqueued for further
// expansion; image manifests are leaves. Missing nested indexes are skipped so sibling
// children still sync; errors at the root reference still fail the walk.
func expandIndexChildren(root string, getChildren func(ref string) ([]childToSync, error),
) ([]childToSync, error) {
	seen := make(map[string]struct{})
	out := make([]childToSync, 0)
	queue := []string{root}

	for len(queue) > 0 {
		ref := queue[0]
		queue = queue[1:]

		children, err := getChildren(ref)
		if err != nil {
			if ref != root && isUnresolvedRemoteManifestErr(err) {
				continue
			}

			return nil, err
		}

		for _, child := range children {
			if _, ok := seen[child.digest]; ok {
				continue
			}

			seen[child.digest] = struct{}{}
			out = append(out, child)

			if child.strategy == copySparseIndex {
				queue = append(queue, child.digest)
			}
		}
	}

	return out, nil
}

// isUnresolvedRemoteManifestErr reports missing remote content after Remote helpers
// have mapped regclient errors to zot errors (see mapRegclientManifestErr).
func isUnresolvedRemoteManifestErr(err error) bool {
	return errors.Is(err, zerr.ErrManifestNotFound) ||
		errors.Is(err, zerr.ErrBlobNotFound) ||
		errors.Is(err, zerr.ErrRepoNotFound)
}

// filterChildrenToSync returns one level of index children to materialize for periodic sync.
// Effective allowlist is content[].platforms if set for remoteRepo, else config.Platforms;
// empty means all children. Non-list images yield no children (already fully copied by
// copySparseIndex). Nested indexes use copySparseIndex; image manifests use copyDigestComplete.
func (service *BaseService) filterChildrenToSync(ctx context.Context, remoteRepo, reference string,
) ([]childToSync, error) {
	service.clientLock.RLock()
	defer service.clientLock.RUnlock()

	descriptors, err := service.remote.GetManifestList(ctx, remoteRepo, reference)
	if err != nil {
		return nil, err
	}

	if len(descriptors) == 0 {
		return nil, nil
	}

	allowlist := service.contentManager.EffectivePlatforms(remoteRepo, service.config.Platforms)
	children := make([]childToSync, 0, len(descriptors))

	for _, desc := range descriptors {
		include, strategy, err := includeChildForPlatformFilter(desc, allowlist)
		if err != nil {
			return nil, err
		}

		if !include {
			service.log.Debug().Str("repo", remoteRepo).Str("reference", reference).
				Str("digest", desc.Digest.String()).Interface("platform", desc.Platform).
				Msg("periodic sync: skipping child platform not in allowlist")

			continue
		}

		children = append(children, childToSync{
			digest:    desc.Digest.String(),
			mediaType: desc.MediaType,
			strategy:  strategy,
		})
	}

	return children, nil
}

// includeChildForPlatformFilter decides whether a list child should be materialized /
// traversed under the periodic platforms allowlist. Platform-less nested indexes are
// always included so allowlisted leaves beneath them can be discovered.
func includeChildForPlatformFilter(desc descriptor.Descriptor, allowlist []string,
) (bool, copyStrategy, error) {
	strategy := copyStrategyForDescriptor(desc)
	isNestedList := strategy == copySparseIndex
	platformLess := desc.Platform == nil || desc.Platform.OS == ""

	if isNestedList && platformLess {
		return true, strategy, nil
	}

	match, err := descriptorMatchesPlatforms(desc.Platform, allowlist)
	if err != nil {
		return false, strategy, err
	}

	return match, strategy, nil
}

func copyStrategyForDescriptor(desc descriptor.Descriptor) copyStrategy {
	switch desc.MediaType {
	case mediatype.OCI1ManifestList, mediatype.Docker2ManifestList:
		return copySparseIndex
	default:
		return copyDigestComplete
	}
}

// descriptorMatchesPlatforms reports whether a descriptor's platform is included in allowlist.
// Empty allowlist means all platforms. Matches regclient ImageWithPlatforms empty-OS rules.
func descriptorMatchesPlatforms(target *platform.Platform, allowlist []string) (bool, error) {
	if len(allowlist) == 0 {
		return true, nil
	}

	if target == nil || target.OS == "" {
		return slices.Contains(allowlist, ""), nil
	}

	for _, entry := range allowlist {
		if entry == "" {
			continue
		}

		plat, err := platform.Parse(entry)
		if err != nil {
			return false, err
		}

		if platform.Match(*target, plat) {
			return true, nil
		}
	}

	return false, nil
}

// shouldSeedRef reports whether syncRef seeds a sync of mediaType from local storage: image
// manifests only (an index re-enters syncRef per child). Streamed syncs seed too: seeded blobs are
// ones the repo already stores, which get no stream (see StoreImageForStreaming).
func (service *BaseService) shouldSeedRef(mediaType string) bool {
	return compat.IsImageManifestMediaType(mediaType)
}

/*
seedRef pre-seeds the temp OCI layout behind localImageRef with blobs the local
store already holds for localRepo, so that the ImageCopy that follows only
downloads content actually missing: regclient checks for existing content on
the copy target before fetching from upstream.

The manifest tree rooted at digest (identical locally and upstream, since sync
preserves digests) is walked local-first: manifests are ordinary blobs in the
local store, so walking an already stored image needs no upstream requests.
Manifests missing locally (e.g. a new tag sharing most layers with an already
synced one) are fetched from upstream by digest instead.

Seeding is best-effort: any blob that cannot be seeded is simply downloaded by
ImageCopy as before.
*/
func (service *BaseService) seedRef(
	ctx context.Context,
	localRepo string,
	remoteImageRef, localImageRef ref.Ref,
	digest godigest.Digest,
) error {
	tempStore, err := getImageStoreFromImageReference(localRepo, localImageRef, service.log)
	if err != nil {
		return err
	}

	// A valid empty layout (in particular index.json) must exist up front for
	// regclient to answer the presence checks ImageCopy runs.
	if err := tempStore.InitRepo(ctx, localRepo); err != nil {
		return err
	}

	// regclient's defaultConcurrent (unexported); regclient likewise treats a
	// configured 0 as this default
	reqConcurrent := 3
	if service.config.ReqConcurrent != nil && *service.config.ReqConcurrent > 0 {
		reqConcurrent = *service.config.ReqConcurrent
	}

	seeder := &refSeeder{
		service:        service,
		imageStore:     service.storeController.GetImageStore(localRepo),
		tempStore:      tempStore,
		localRepo:      localRepo,
		remoteImageRef: remoteImageRef,
		slots:          make(chan struct{}, reqConcurrent),
	}

	seeder.seedManifest(ctx, digest)

	if seeded := seeder.seeded.Load(); seeded > 0 {
		service.log.Info().Str("repo", localRepo).Str("digest", digest.String()).
			Int64("blobs", seeded).
			Msg("seeded temp sync dir with blobs already present in local storage")
	}

	return nil
}

// downloadStreamedBlobs downloads localRepo:reference's streamed blobs, feeding their clients (see
// StreamManager.DownloadStreamedBlobs), and links each into the temp layout behind localImageRef.
// ImageCopy then finds them present, so one download and one file on disk serve both the clients
// and the sync. A blob not placed here is downloaded by ImageCopy as usual.
func (service *BaseService) downloadStreamedBlobs(ctx context.Context, localRepo, reference string,
	remoteImageRef, localImageRef ref.Ref,
) {
	layoutDir, err := ocidirLayoutPath(localImageRef)
	if err != nil {
		service.log.Error().Err(err).Str("repo", localRepo).Str("reference", reference).
			Msg("failed to find temp sync dir, not streaming the image's blobs")

		return
	}

	fetch := func(ctx context.Context, desc descriptor.Descriptor) (*blob.BReader, error) {
		return service.rc.BlobGet(ctx, remoteImageRef, desc)
	}

	var priority BlobFetcher

	if priorityRC := service.priorityRC; priorityRC != nil {
		priority = func(ctx context.Context, desc descriptor.Descriptor) (*blob.BReader, error) {
			return priorityRC.BlobGet(ctx, remoteImageRef, desc)
		}
	}

	for digest, streamFile := range service.streamManager.DownloadStreamedBlobs(
		ctx, localRepo, reference, fetch, priority,
	) {
		// The path regclient's ocidir checks before downloading a blob.
		layoutFile := path.Join(layoutDir, "blobs", digest.Algorithm().String(), digest.Encoded())

		if err := linkOrCopyFile(streamFile, layoutFile); err != nil {
			service.log.Warn().Err(err).Str("repo", localRepo).Str("blob", digest.String()).
				Msg("failed to place streamed blob in temp sync dir, the sync will download it again")
		}
	}
}

func (service *BaseService) syncRef(ctx context.Context, localRepo string, remoteImageRef, localImageRef ref.Ref,
	remoteDigest godigest.Digest, mediaType string, strategy copyStrategy, feedStreams bool,
) error {
	var reference string

	var skipImage bool

	var err error

	// Prefer the local reference (tag) for CanSkip so digest-pinned remotes still
	// check the destination tag the caller is committing.
	switch {
	case localImageRef.Tag != "":
		reference = localImageRef.Tag
	case remoteImageRef.Tag != "":
		reference = remoteImageRef.Tag
	case localImageRef.Digest != "":
		reference = localImageRef.Digest
	default:
		reference = remoteImageRef.Digest
	}

	// Only the sync behind a staged stream feeds it (see FeedStreams). The staged check is a
	// safety net: with nothing staged, there are no streams to download.
	var streamed bool

	if feedStreams && service.config.IsStreamEnabled() {
		if service.streamManager == nil {
			return zerr.ErrStreamManagerNotInitialized
		}

		_, streamed = service.streamManager.StreamingImageManifest(localRepo, reference)
	}

	// check if image is already synced
	skipImage, err = service.destination.CanSkipImage(localRepo, reference, remoteDigest)
	if err != nil {
		service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
			Str("repo", localRepo).Str("reference", reference).
			Msg("couldn't check if the local image can be skipped")
	}

	if !skipImage {
		service.log.Info().Str("remote image", remoteImageRef.CommonName()).
			Str("local image", fmt.Sprintf("%s:%s", localRepo, reference)).Msg("syncing image")

		if strategy == copySparseIndex && compat.IsImageIndexMediaType(mediaType) {
			// Explicit index-only copy: never recurse into children
			err = service.copySparseIndexManifest(ctx, remoteImageRef, localImageRef)
		} else {
			// best-effort: seed the temp layout with blobs the local store
			// already holds, so ImageCopy only downloads missing content.
			if service.shouldSeedRef(mediaType) {
				if err := service.seedRef(ctx, localRepo, remoteImageRef, localImageRef, remoteDigest); err != nil {
					service.log.Warn().Err(err).Str("errortype", common.TypeOf(err)).
						Str("repo", localRepo).Str("reference", reference).
						Msg("failed to seed temp sync dir from local storage")
				}
			}

			if streamed {
				service.downloadStreamedBlobs(ctx, localRepo, reference, remoteImageRef, localImageRef)
			}

			// Image manifests (and copyDigestComplete): full config + layers.
			err = service.rc.ImageCopy(ctx, remoteImageRef, localImageRef)
		}

		if err != nil {
			service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
				Str("remote image", remoteImageRef.CommonName()).
				Str("local image", fmt.Sprintf("%s:%s", localRepo, reference)).Msg("failed to sync image")

			// Map so missing digests stay skippable when HeadManifest was skipped
			// (periodic children carry digest+mediaType from the parent descriptor).
			return mapRegclientManifestErr(err)
		}

		return nil
	}

	service.log.Info().Str("remote image", remoteImageRef.CommonName()).
		Str("local image", fmt.Sprintf("%s:%s", localRepo, reference)).
		Msg("skipping image because it's already synced")

	return nil
}

// copySparseIndexManifest writes only the remote index/list manifest into the local
// temp layout. Children are not fetched; later ensures materialize selected digests.
func (service *BaseService) copySparseIndexManifest(ctx context.Context, remoteImageRef, localImageRef ref.Ref,
) error {
	man, err := service.rc.ManifestGet(ctx, remoteImageRef)
	if err != nil {
		return err
	}

	return service.rc.ManifestPut(ctx, localImageRef, man)
}

// ensureImage runs syncImage once per localRepo+remoteRepo+reference+behavior-affecting
// opts (shared singleflight). remoteRepo is part of the key so destination/stripPrefix
// remaps of distinct upstreams to the same local name do not share a flight.
func (service *BaseService) ensureImage(ctx context.Context, localRepo, remoteRepo, reference string,
	repoTags []string, opts syncImageOptions,
) error {
	key := imageFlightKey(localRepo, remoteRepo, reference, opts)

	_, err, _ := service.imageFlight.Do(key, func() (any, error) {
		return nil, service.syncImage(ctx, localRepo, remoteRepo, reference, repoTags, opts)
	})

	return err
}

// imageFlightKey is ensureImage's singleflight key. It includes FeedStreams, or a streaming sync
// could join a non-feeding flight and leave its clients waiting. MediaType is left out: it only
// skips a HeadManifest for the already-keyed TagContentDigest.
func imageFlightKey(localRepo, remoteRepo, reference string, opts syncImageOptions) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%t\x00%t\x00%d\x00%s\x00%t",
		localRepo, remoteRepo, reference, opts.WithReferrers, opts.SkipOnlySigned, opts.Strategy,
		opts.TagContentDigest.String(), opts.FeedStreams)
}

// rejectUnsupportedRootMedia rejects roots that sync cannot store: Docker types without
// docker2s2, and anything that is neither an image manifest nor an index/list.
func (service *BaseService) rejectUnsupportedRootMedia(repo, reference, mediaType string) error {
	isDocker := compat.IsCompatibleManifestMediaType(mediaType) ||
		compat.IsCompatibleManifestListMediaType(mediaType)
	if isDocker && !service.config.IsDockerCompatEnabled() {
		service.log.Info().Str("repo", repo).Str("reference", reference).Str("mediaType", mediaType).
			Msg("skipping docker media type because http.compat docker2s2 is not enabled")

		return fmt.Errorf("%w: mediaType %q", zerr.ErrSyncDockerCompatRequired, mediaType)
	}

	if compat.IsImageManifestMediaType(mediaType) || compat.IsImageIndexMediaType(mediaType) {
		return nil
	}

	service.log.Info().Str("repo", repo).Str("reference", reference).Str("mediaType", mediaType).
		Msg("skipping unsupported root media type")

	return fmt.Errorf("%w: mediaType %q", zerr.ErrMediaTypeNotSupported, mediaType)
}

// enforceOnlySigned returns zerr.ErrSyncImageNotSigned when OnlySigned is set and tag has no
// signature (referrer, or legacy cosign tag when those are synced). A legacy cosign signature
// tag, and skipOnlySigned, skip the check. FetchManifest runs it too, so a streamed manifest is
// checked before it reaches the client.
func (service *BaseService) enforceOnlySigned(ctx context.Context, remoteRepo, tag string,
	remoteImageRef ref.Ref, remoteDigest godigest.Digest, repoTags []string, skipOnlySigned bool,
) error {
	checkIsSigned := service.config.OnlySigned != nil && *service.config.OnlySigned &&
		!skipOnlySigned &&
		!common.IsCosignSignature(tag)

	if !checkIsSigned {
		return nil
	}

	referrers, err := service.rc.ReferrerList(ctx, remoteImageRef)
	if err != nil {
		service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", remoteRepo).
			Err(err).Msg("failed to get referrers for repo")

		return err
	}

	isSigned := hasSignatureReferrers(referrers)
	if service.config.ShouldSyncLegacyCosignTags() {
		// legacy fallback: verify repo contains a cosign signature tag for this manifest
		if len(repoTags) == 0 {
			repoTags, err = service.getTagsUnlocked(ctx, remoteRepo, false)
			if err != nil {
				service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", remoteRepo).
					Err(err).Msg("error while getting tags for repo")

				return err
			}
		}

		hasCosignSignature := slices.Contains(repoTags, fmt.Sprintf("%s-%s.sig", remoteDigest.Algorithm(),
			remoteDigest.Encoded()))

		isSigned = isSigned || hasCosignSignature
	}

	if !isSigned {
		// skip unsigned images
		service.log.Info().Str("image", remoteImageRef.CommonName()).
			Msg("skipping image without mandatory signature")

		return zerr.ErrSyncImageNotSigned
	}

	return nil
}

// syncImage syncs localRepo:tag from remoteRepo:tag, or from opts.TagContentDigest if set (see
// StreamSyncer). Either way it commits under tag.
func (service *BaseService) syncImage(ctx context.Context, localRepo, remoteRepo, tag string,
	repoTags []string, opts syncImageOptions,
) error {
	var remoteDigest godigest.Digest

	var mediaType string

	lookupRef := tag
	if opts.TagContentDigest != "" {
		remoteDigest = opts.TagContentDigest
		lookupRef = remoteDigest.String()
	}

	localImageRef, err := service.destination.GetImageReference(localRepo, tag)
	if err != nil {
		service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
			Str("repo", localRepo).Str("reference", tag).Msg("failed to get a local image reference")

		return err
	}

	// Clean up temp layout on all exit paths after we have a local ref.
	defer service.destination.CleanupImage(localImageRef, localRepo) //nolint: errcheck

	// No stream cleanup here: other syncs can run beside a streaming one, and unstaging would cut
	// off its clients. Only the staging flight unstages (see streamOrSyncImage).

	err = func() error {
		service.clientLock.RLock()
		defer service.clientLock.RUnlock()

		// Close under the lock (rc can be replaced on credential refresh). CommitAll only
		// needs the destination temp path on localImageRef, not an open regclient handle.
		defer service.rc.Close(ctx, localImageRef)

		// One GetImageReference for the pin; HeadManifestRef reuses that ref (no second parse).
		remoteImageRef, err := service.remote.GetImageReference(remoteRepo, lookupRef)
		if err != nil {
			service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
				Str("repository", remoteRepo).Str("reference", lookupRef).Msg("couldn't get a remote image reference")

			return err
		}

		if opts.TagContentDigest != "" && opts.MediaType != "" {
			mediaType = opts.MediaType
		} else {
			var headDigest godigest.Digest

			headCtx, cancel := withManifestCheckTimeout(ctx, opts.ManifestCheckTimeout)
			headDigest, mediaType, err = service.remote.HeadManifestRef(headCtx, remoteImageRef)

			cancel()

			if err != nil {
				service.logManifestCheckTimeout(ctx, headCtx, remoteImageRef.CommonName())
				service.log.Error().Err(err).Str("repository", remoteRepo).Str("reference", lookupRef).
					Msg("failed to get upstream image manifest details")

				return err
			}

			if opts.TagContentDigest == "" {
				remoteDigest = headDigest
			}
		}

		if err := service.rejectUnsupportedRootMedia(remoteRepo, tag, mediaType); err != nil {
			return err
		}

		// Pin remote content by digest so ImageCopy / referrers cannot follow a moved tag.
		remoteImageRef = remoteImageRef.SetDigest(remoteDigest.String())

		defer service.rc.Close(ctx, remoteImageRef)

		if err := service.enforceOnlySigned(ctx, remoteRepo, tag, remoteImageRef, remoteDigest,
			repoTags, opts.SkipOnlySigned); err != nil {
			return err
		}

		// first sync image (CanSkip uses upstream digest; no Docker→OCI conversion).
		err = service.syncRef(ctx, localRepo, remoteImageRef, localImageRef, remoteDigest,
			mediaType, opts.Strategy, opts.FeedStreams)
		if err != nil {
			return err
		}

		if opts.WithReferrers {
			_ = service.syncReferrers(ctx, repoTags, localRepo, remoteRepo, localImageRef, remoteImageRef, true)
		}

		return nil
	}()
	if err != nil {
		return err
	}

	// Commit outside clientLock so credential refresh is not blocked on local I/O.
	err = service.destination.CommitAll(localRepo, localImageRef)
	if err != nil {
		service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", localRepo).
			Err(err).Msg("failed to commit image")

		return err
	}

	service.log.Info().Str("repo", localRepo).Str("reference", tag).Msg("successfully synced image")

	return nil
}

func (service *BaseService) getTags(ctx context.Context, repo string, noCache bool) ([]string, error) {
	if !noCache {
		if isValid, tags := service.tagsCache.Get(repo); isValid {
			return tags, nil
		}
	}

	service.clientLock.RLock()
	defer service.clientLock.RUnlock()

	return service.getTagsUnlocked(ctx, repo, noCache)
}

// getTagsUnlocked lists tags without taking clientLock. Caller must hold clientLock for
// reading when contacting the remote (cache hits do not touch remote/rc).
func (service *BaseService) getTagsUnlocked(ctx context.Context, repo string, noCache bool) ([]string, error) {
	var isValid bool

	var tags []string

	var err error

	if !noCache {
		isValid, tags = service.tagsCache.Get(repo)
	}

	if !isValid || noCache {
		tags, err = service.remote.GetTags(ctx, repo)
		if err != nil {
			return nil, err
		}

		service.tagsCache.Set(repo, tags)
	}

	return tags, nil
}

// syncs referrers of the given subject, when recursive is true also syncs referrers of those referrers.
// Caller must hold clientLock for reading (uses remote and rc).
func (service *BaseService) syncReferrers(ctx context.Context, tags []string, localRepo, remoteRepo string,
	localImageRef ref.Ref, remoteImageRef ref.Ref, recursive bool,
) error {
	seen := []string{}

	var err error

	if service.config.ShouldSyncLegacyCosignTags() && len(tags) == 0 {
		tags, err = service.getTagsUnlocked(ctx, remoteRepo, false)
		if err != nil {
			service.log.Error().Str("errorType", common.TypeOf(err)).Str("repo", remoteRepo).
				Err(err).Msg("error while getting tags for repo")

			return err
		}
	}

	var inner func(ctx context.Context, tags []string, localRepo, remoteRepo string,
		localImageRef ref.Ref, remoteImageRef ref.Ref, seen []string, recursive bool,
	) error

	inner = func(ctx context.Context, tags []string, localRepo, remoteRepo string,
		localImageRef ref.Ref, remoteImageRef ref.Ref, seen []string, recursive bool,
	) error {
		var err error

		remoteDigest := godigest.Digest(remoteImageRef.Digest)

		if remoteImageRef.Tag != "" {
			remoteDigest, _, err = service.remote.HeadManifest(ctx, remoteRepo, remoteImageRef.Tag)
			if err != nil {
				service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
					Str("repo", remoteRepo).Str("remote reference", remoteImageRef.Tag).Msg("failed to get manifest")

				return err
			}
		}

		// is seen
		if slices.Contains(seen, remoteDigest.String()) {
			return nil
		}

		seen = append(seen, remoteDigest.String())

		referrers, err := service.rc.ReferrerList(ctx, remoteImageRef)
		if err != nil {
			return err
		}

		for _, desc := range referrers.Descriptors {
			remoteImageRef = remoteImageRef.SetDigest(desc.Digest.String())

			localImageRef = localImageRef.SetDigest(desc.Digest.String())

			err = service.syncRef(ctx, localRepo, remoteImageRef, localImageRef, desc.Digest,
				desc.MediaType, copyDigestComplete, false)
			if err != nil {
				service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
					Str("repo", localRepo).Str("local reference", localImageRef.Tag).
					Str("remote reference", remoteImageRef.Tag).Msg("failed to sync referrer")
			}

			if recursive {
				_ = inner(ctx, tags, localRepo, remoteRepo, localImageRef, remoteImageRef, seen, recursive)
			}
		}

		if service.config.ShouldSyncLegacyCosignTags() {
			// try legacy cosign-style tags (sha256-<subjectDigest>.<suffix>)
			prefix := fmt.Sprintf("%s-%s.", remoteDigest.Algorithm(), remoteDigest.Encoded())
			for _, tag := range tags {
				if strings.Contains(tag, prefix) {
					remoteTagRef := remoteImageRef.SetTag(tag)
					legacyDigest, _, headErr := service.remote.HeadManifestRef(ctx, remoteTagRef)
					if headErr != nil {
						service.log.Error().Err(headErr).Str("errortype", common.TypeOf(headErr)).
							Str("repo", remoteRepo).Str("remote reference", tag).Msg("failed to get manifest")

						err = headErr

						continue
					}

					// Use the same manifest for the skip check, copy, and recursive discovery.
					if legacyDigest != "" {
						remoteTagRef = remoteTagRef.SetDigest(legacyDigest.String())
					}

					localTagRef := localImageRef.SetTag(tag)
					err = service.syncRef(ctx, localRepo, remoteTagRef, localTagRef, legacyDigest,
						"", copyDigestComplete, false)
					if err != nil {
						service.log.Error().Err(err).Str("errortype", common.TypeOf(err)).
							Str("repo", localRepo).Str("local reference", tag).
							Str("remote reference", tag).Msg("failed to sync referrer")
					}

					if recursive {
						_ = inner(ctx, tags, localRepo, remoteRepo, localTagRef, remoteTagRef, seen, recursive)
					}
				}
			}
		}

		return err
	}

	return inner(ctx, tags, localRepo, remoteRepo, localImageRef, remoteImageRef, seen, recursive)
}

func (service *BaseService) ResetCatalog() {
	service.log.Info().Msg("resetting catalog")

	service.repositories = []string{}
}

func getTLSConfigOption(url *url.URL, tlsVerify *bool) config.TLSConf {
	// by default enabled
	tls := config.TLSEnabled

	// tlsVerify is to false
	if tlsVerify != nil {
		if !*tlsVerify {
			tls = config.TLSInsecure
		}
	}

	// conn is http => disabled
	if url.Scheme == "http" {
		tls = config.TLSDisabled
	}

	return tls
}

// httpRetryDelayBounds returns regclient WithDelay arguments for HTTP retry backoff.
// When maxRetryDelay is unset, delayMax defaults to delayInit so existing configs keep a fixed retry interval.
// Set maxRetryDelay greater than retryDelay to enable exponential backoff up to that cap.
func httpRetryDelayBounds(opts syncconf.RegistryConfig) (time.Duration, time.Duration, bool) {
	if opts.RetryDelay == nil {
		return 0, 0, false
	}

	delayInit := *opts.RetryDelay
	delayMax := delayInit

	if opts.MaxRetryDelay != nil {
		delayMax = *opts.MaxRetryDelay
	}

	return delayInit, delayMax, true
}

// effectiveMaxIdleConnsPerHost returns the transport's MaxIdleConnsPerHost setting: the
// configured override when set, or — when DisableHTTP2 is enabled — reqConcurrent, so the idle
// pool is sized to match how many HTTP/1.1 connections can actually be in flight (otherwise it
// stays at Go's default of 2, and connections beyond that get closed instead of pooled, undoing
// most of DisableHTTP2's benefit under concurrency). Otherwise 0, meaning "leave it at the Go
// default" (the same value the cloned http.DefaultTransport already carries).
func effectiveMaxIdleConnsPerHost(opts syncconf.RegistryConfig, reqConcurrent int64) int {
	if opts.MaxIdleConnsPerHost != nil {
		return *opts.MaxIdleConnsPerHost
	}

	if opts.DisableHTTP2 != nil && *opts.DisableHTTP2 {
		return int(reqConcurrent)
	}

	return 0
}

// pinHTTP1ALPN returns tlsConfig with NextProtos pinned to exclude HTTP/2, so ALPN negotiation
// itself excludes "h2" even if the upstream would otherwise select it (clearing Transport.TLSNextProto
// alone isn't enough for that). tlsConfig may be nil: http.Transport.Clone() lazily runs Go's own
// HTTP/2 auto-configuration on its source transport first, which in virtually every real build sets a
// non-nil TLSClientConfig before Clone() copies it — but that's an internal net/http implementation
// detail, not a guarantee, so this stays nil-safe rather than assuming it.
func pinHTTP1ALPN(tlsConfig *tls.Config) *tls.Config {
	if tlsConfig == nil {
		// No fields set here diverge from http.DefaultTransport's TLS behavior (e.g. MinVersion
		// stays at Go's secure default); this only exists as a place to pin NextProtos below.
		tlsConfig = &tls.Config{} //nolint:gosec
	}

	tlsConfig.NextProtos = []string{"http/1.1"}

	return tlsConfig
}

// applySyncTransportOptions applies DisableHTTP2 and MaxIdleConnsPerHost to transport in place.
// Extracted out of newClient so a unit test can inspect the resulting *http.Transport directly:
// newClient only returns a *regclient.RegClient, which wraps the transport and doesn't expose it.
func applySyncTransportOptions(transport *http.Transport, opts syncconf.RegistryConfig, reqConcurrent int64) {
	// DisableHTTP2: net/http multiplexes every request to a host onto a single HTTP/2 connection,
	// so all of it shares one TCP congestion window regardless of client-side concurrency. Forcing
	// HTTP/1.1 makes each concurrent request open its own TCP connection instead.
	if opts.DisableHTTP2 != nil && *opts.DisableHTTP2 {
		transport.ForceAttemptHTTP2 = false
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		transport.TLSClientConfig = pinHTTP1ALPN(transport.TLSClientConfig)
	}

	transport.MaxIdleConnsPerHost = effectiveMaxIdleConnsPerHost(opts, reqConcurrent)
}

func newClient(opts syncconf.RegistryConfig, credentials syncconf.CredentialsFile, logger log.Logger,
) (*regclient.RegClient, []config.Host, error) {
	urls, err := parseRegistryURLs(opts.URLs)
	if err != nil {
		return nil, nil, err
	}

	mirrorsHosts := make([]string, 0)
	for _, url := range urls[1:] {
		mirrorsHosts = append(mirrorsHosts, url.Host)
	}

	mainHost := urls[0].Host

	hostConfig := config.Host{}

	host := config.HostNew()
	if host != nil {
		hostConfig = *host
	}

	hostConfig.Name = mainHost
	hostConfig.Hostname = mainHost
	hostConfig.Mirrors = mirrorsHosts
	hostConfig.RepoAuth = true

	// Override regclient's per-host concurrency/rate limits when configured. regclient applies these
	// limits independently per host: the value set here on the upstream host is also copied onto each
	// mirror, so the effective cap is per host, not a shared total across the upstream and its mirrors.
	// When unset, regclient's defaults are kept (ReqConcurrent=3, ReqPerSec=0 i.e. unlimited).
	if opts.ReqConcurrent != nil {
		hostConfig.ReqConcurrent = int64(*opts.ReqConcurrent)
	}

	if opts.ReqPerSec != nil {
		hostConfig.ReqPerSec = *opts.ReqPerSec
	}

	// set TLS configuration
	tlsConf := getTLSConfigOption(urls[0], opts.TLSVerify)
	hostConfig.TLS = tlsConf

	if opts.CertDir != "" {
		clientCert, clientKey, regCert, err := getCertificates(opts.CertDir)
		if err != nil {
			return nil, nil, err
		}

		hostConfig.ClientCert = clientCert
		hostConfig.ClientKey = clientKey
		hostConfig.RegCert = regCert
	}

	if mainHost == regclient.DockerRegistryAuth ||
		mainHost == regclient.DockerRegistryDNS ||
		mainHost == regclient.DockerRegistry ||
		mainHost == "index.docker.io" {
		hostConfig.Name = regclient.DockerRegistry
		hostConfig.Hostname = regclient.DockerRegistryDNS
		hostConfig.CredHost = regclient.DockerRegistryAuth
	}

	creds, ok := credentials[mainHost]
	if ok {
		hostConfig.User = creds.Username
		hostConfig.Pass = creds.Password
	}

	hostConfigOpts := []config.Host{}
	hostConfigOpts = append(hostConfigOpts, hostConfig)

	for _, mirror := range mirrorsHosts {
		mirrorHostConfig := hostConfig
		mirrorHostConfig.Name = mirror
		mirrorHostConfig.Hostname = mirror

		creds, ok := credentials[mirror]
		if ok {
			mirrorHostConfig.User = creds.Username
			mirrorHostConfig.Pass = creds.Password
		}

		hostConfigOpts = append(hostConfigOpts, mirrorHostConfig)
	}

	regOpts := []reg.Opts{}

	if opts.CertDir != "" {
		regOpts = append(regOpts, reg.WithCertDirs([]string{opts.CertDir}))
	}

	if opts.MaxRetries != nil {
		regOpts = append(regOpts, reg.WithRetryLimit(*opts.MaxRetries))
	}

	if delayInit, delayMax, ok := httpRetryDelayBounds(opts); ok {
		regOpts = append(regOpts, reg.WithDelay(delayInit, delayMax))
	}

	// Configure transport with timeouts to prevent indefinite hangs.
	// See https://blog.cloudflare.com/the-complete-guide-to-golang-net-http-timeouts/
	// Clone DefaultTransport to preserve proxy/TLS settings and existing timeouts
	// (DialContext: 30s, TLSHandshakeTimeout: 10s).
	// regclient uses DefaultTransport internally if no custom transport is provided, so this ensures compatibility.
	transport := http.DefaultTransport.(*http.Transport).Clone() //nolint: forcetypeassert

	// ResponseHeaderTimeout: prevents hanging when server connects but doesn't send headers.
	// Set programmatically in root.go. This timeout applies only to waiting for response headers
	// after the request is sent. It does NOT include DialContext (30s) or TLSHandshakeTimeout (10s),
	// which are separate component timeouts. Doesn't cover body transfer time, which is expected
	// to be slow for large images.
	transport.ResponseHeaderTimeout = opts.ResponseHeaderTimeout

	// hostConfig.ReqConcurrent already holds the effective per-host concurrency cap at this point
	// (regclient's default of 3, from HostNew() above, or opts.ReqConcurrent if it was set).
	applySyncTransportOptions(transport, opts, hostConfig.ReqConcurrent)

	// Use SyncTimeout for overall HTTP client timeout. This is the maximum time for the entire
	// HTTP request, covering all stages: DialContext (connection establishment), TLSHandshakeTimeout
	// (TLS handshake), ResponseHeaderTimeout (waiting for headers), and body transfer time.
	// Critical for periodic sync operations (catalog listing, SyncRepo, getTags) which don't use
	// on-demand timeout contexts and could otherwise hang indefinitely if upstream doesn't respond.
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   opts.SyncTimeout,
	}
	regOpts = append(regOpts, reg.WithHTTPClient(httpClient))

	client := regclient.New(
		regclient.WithDockerCerts(),
		regclient.WithDockerCreds(),
		regclient.WithRegOpts(regOpts...),
		regclient.WithConfigHost(hostConfigOpts...),
		regclient.WithSlog(logger.Logger),
	)

	return client, hostConfigOpts, nil
}
