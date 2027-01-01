package imagestore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"reflect"
	"time"

	"github.com/distribution/distribution/v3/registry/storage/driver"
	guuid "github.com/gofrs/uuid"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	storageConstants "zotregistry.dev/zot/v2/pkg/storage/constants"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

// blobLifecycle holds everything the image store does differently on local storage and on
// remote (object) storage. The image store asks it, and never checks which driver it runs on:
// newBlobLifecycle makes that choice once, when the store is created.
//
// The differences come from two places. Local storage is a filesystem the store owns: it has
// real directories, and dedupe makes each copy of a blob a hardlink to the same inode, so
// every copy holds the content. Remote storage keeps no empty directories, and dedupe leaves
// a zero-byte placeholder at each copy except the one holding the content.
//
// Shared content is never rewritten in place on local storage: readers in other repos hold no
// lock that excludes the writer, and would see the file truncated or half-written. A repair
// writes a new file and renames it over each copy instead (see RepairSharedContent).
//
// The lifecycle owns the placeholder model, so the image store never assumes it:
//   - IsPlaceholder decides whether a read has to go through the cache to find the content,
//     and which copies the dedupe and restore walks treat as placeholders.
//   - HandOffContent keeps the content alive when the copy holding it is deleted, which only a
//     store an earlier release wrote, opened with dedupe off and so never upgraded to the global
//     blobstore, still has: there a repo's copy is the origin until the restore walk is done.
//   - RepairSharedContent replaces wrong shared content with a verified upload.
//   - DeletesCanDestroySharedContent decides whether deletes wait for the dedupe walk.
//
// What stays in the image store is the driver-independent integrity rule: a zero-byte file
// for a digest that is not the empty one is never served, and never used as a dedupe origin.
type blobLifecycle interface { //nolint:interfacebloat
	// IsPlaceholder reports whether the file at a copy of digest, as already stat'd, is a
	// dedupe placeholder whose content is at the path the cache records.
	// Local: never, since a hardlink holds the content. Remote: a zero-byte file for a
	// digest that is not the empty one.
	IsPlaceholder(digest godigest.Digest, binfo driver.FileInfo) bool

	// LinkBlob makes dstPath stand for the content at srcPath, during dedupe. Linking a path
	// onto itself does nothing.
	// Local: a hardlink. Remote: a zero-byte placeholder at dstPath.
	LinkBlob(srcPath, dstPath string) error

	// HandOffContent is called when fromPath, the copy holding digest's content (fromSize
	// bytes), is about to be deleted and toPath is the copy that is to become the origin. It
	// makes sure toPath holds the content, and reports whether doing so removed fromPath; if
	// not, the caller still has to delete it. A toPath missing from storage is reported as the
	// driver's missing error, so that the caller can drop it and try another copy.
	// Local: a hardlink already holds the content, unless toPath is a corrupt zero-size copy
	// (older dedupe walks recorded them without repair); fromPath is moved onto such a copy.
	// Nothing is moved for the empty digest, or when fromPath is empty too, as when both are
	// links to one truncated inode, where a rename would succeed without removing either.
	// Remote: if toPath is zero-size (a placeholder, or a copy of the empty digest), fromPath
	// is moved onto it; a toPath that already holds the content is left alone.
	HandOffContent(digest godigest.Digest, fromPath string, fromSize int64, toPath string) (removedFrom bool, err error)

	// ValidateBlobsDir reports whether the repo at repoDir has the blobs directory an image
	// layout needs. Local: blobs/ must exist and be a directory. Remote: object stores keep
	// no empty directories, so there is nothing to check.
	ValidateBlobsDir(repoDir string) (bool, error)

	// RedirectURL returns a URL a client can fetch a blob from directly, or "" when blobs are
	// served by zot itself. blobPath is called only when a URL can be made, to find the path
	// holding the blob's content. Local: always "". Remote: the driver's URL for that path.
	RedirectURL(r *http.Request, blobPath func() (string, error)) (string, error)

	// UpdateStorageUsage refreshes the storage-usage metric for repo. Local: measures the repo
	// directory. Remote: nothing, since measuring would mean listing every object in the repo.
	UpdateStorageUsage(repo string)

	// DeletesCanDestroySharedContent reports whether deleting a blob the cache does not know
	// about can remove content other repos still use, so that such deletes have to wait for
	// the dedupe walk to have recorded every blob (see RunDedupeBlobs and deleteBlob). Only a
	// store an earlier release wrote, opened with dedupe off, can still have such a blob: an
	// upgraded store keeps shared content in the global blobstore, never in a repo copy.
	// Local: no, an inode with several hard links outlives any one of them. Remote: yes, a
	// placeholder does not hold the content, which is stored once.
	DeletesCanDestroySharedContent() bool

	// RepairSharedContent replaces the content at originPath, which every deduped copy of the
	// blob shares, with the verified content at uploadPath, and consumes uploadPath. It is used
	// when a push finds the shared content wrong; the cache is not changed. recorded are the
	// copies the cache knows; scan lists every path a copy could be at, for copies it does not.
	// The caller holds the blobstore's write lock, so no copy is linked or deleted meanwhile.
	// Local: copies share one inode. Rewriting it in place would let a reader in another repo,
	// which holds only that repo's lock, see it truncated or half-written, so the upload becomes
	// a new inode instead: each copy still on the old one is relinked to it (a link under a temp
	// name, renamed over the copy), then uploadPath is renamed over originPath, last. A failure
	// part way relinks the copies it moved back to originPath, still the old inode, so nothing is
	// left outside originPath's link count and a retry repairs every copy again. originPath must be
	// the canonical copy, the global blobstore payload where there is one, so that only a complete
	// repair makes it right. Every rename is atomic:
	// a reader, an open stream included, sees the old content or the new, never part of either.
	// Remote: placeholders resolve to originPath, so uploadPath is moved onto it.
	RepairSharedContent(uploadPath, originPath string, recorded []string, scan func() ([]string, error)) error

	// SharesContent reports whether the file at filePath is the content of other copies too, so
	// that it must be repaired with RepairSharedContent rather than rewritten in place.
	// Local: it has more than one hardlink, or the platform reports no count. Remote: never; an
	// object is replaced whole by a write, and placeholders hold no content of their own.
	SharesContent(filePath string) (bool, error)

	// The methods below serve the global blobstore (GlobalBlobsRepo), which holds the one
	// copy of each deduped blob.

	// PromoteCandidate makes the global blobstore copy at dstPath out of a repo's copy at
	// srcPath, of size bytes, making it the canonical copy for that digest. A copy of that size
	// already at dstPath is kept: an interrupted upgrade, or a concurrent restore (another
	// instance's, remotely), left it, and readers may be on it. Otherwise dstPath is replaced
	// whole, never removed or left partial on the way. Local: a hardlink (cheap, same inode),
	// made under a temp name and renamed over dstPath; a copy there on another inode is kept only
	// if it matches its digest, and replaced only by a srcPath that does, else ErrBadBlob
	// (remotely, a payload is verified before it is published). Remote: a streamed copy of the bytes
	// into a staging object, moved over dstPath once complete (Azure's Writer deletes and
	// rewrites its object in place).
	PromoteCandidate(srcPath, dstPath string, size int64) error

	// RemoveMigratedRepoBlob runs once per pre-existing repo copy during the one-time
	// upgrade to the global blobstore, after PromoteCandidate has made the canonical copy and
	// the repo copy is recorded as an owner: every repo copy that holds the content itself
	// must give it up, so the content exists once. Local: a copy on its own inode, written while
	// dedupe was off, is replaced by a hardlink of the canonical copy. Remote: a copy with
	// content is replaced by a placeholder; one already a placeholder, or gone, is left as it is.
	RemoveMigratedRepoBlob(globalBlobPath, repoBlobPath string) error

	// ShouldDeleteGlobalBlob reports whether the global blobstore copy of digest at
	// globalBlobPath is to be deleted now, once a repo's copy is gone and DeleteBlobRef has run.
	// Local: when no repo uses it, by the copy's hardlink count, which is 1 when only the
	// blobstore's own link remains; where the platform does not report one,
	// isDigestReferenced (a cache-based scan) decides. Remote: never, since another instance
	// may be linking the digest; the reclaim sweep deletes it under a claim. A copy already
	// gone is never to be deleted again.
	ShouldDeleteGlobalBlob(globalBlobPath string, digest godigest.Digest,
		isDigestReferenced func(godigest.Digest) (bool, error),
	) (bool, error)

	// IncludeRepoInMountCandidates reports whether repo may be a source for cross-repo blob
	// mounts. Both exclude the global blobstore, which is never a repository.
	IncludeRepoInMountCandidates(repo string) bool

	// PutBlobRef records blobPath in the reference index for the global blobstore payload of
	// digest. For the payload's own path, it records that the payload is there, which a reclaim
	// sweep requires before it deletes one. For a repo copy, it records that repo as an owner;
	// this runs before anything relies on the payload, so that from then on no sweep deletes
	// it, and while a sweep holds a claim on digest it waits for the claim to clear, up to
	// linkerClaimWait, then fails with a transient error for the client to retry.
	// Local: nothing to record, a hardlink keeps the payload.
	PutBlobRef(digest godigest.Digest, blobPath string) error

	// ReclaimGlobalBlobs deletes the global blobstore payloads no repo has owned for at least
	// delay. Local: nothing to do, a payload goes with its last repo copy. Remote: the reclaim
	// sweep (see reclaim.go).
	ReclaimGlobalBlobs(ctx context.Context, delay time.Duration) error

	// DeleteBlobRef drops repoPath's ownership of the global blobstore payload of digest, once its
	// repo copy is gone. Local: nothing to drop, the hardlink went with the copy. Remote: the
	// reference is removed, and once nothing owns digest, a reclaim marker tells the sweep to
	// look at the payload.
	DeleteBlobRef(digest godigest.Digest, repoPath string) error

	// withRefs returns a lifecycle like this one whose reference index is refs, a batch of the
	// cache it was made with (see ImageStore.withCacheBatch). Local: itself, it keeps no index.
	// A wrapper embedding a lifecycle gets the embedded one's, so the batch bypasses the wrapper.
	withRefs(refs storageTypes.Cache) blobLifecycle
}

const (
	// linkerClaimWait bounds how long PutBlobRef waits for a reclaim sweep's claim to clear. A sweep
	// holds one for as long as its payload delete may take, which is well under this.
	linkerClaimWait = 30 * time.Second
	// linkerClaimPoll is how often PutBlobRef retries meanwhile.
	linkerClaimPoll = 250 * time.Millisecond
)

// blobLifecycleDeps is what a blob lifecycle is built with.
type blobLifecycleDeps struct {
	storeDriver storageTypes.Driver
	rootDir     string
	metrics     monitoring.MetricServer
	log         zlog.Logger
	// refs is the store's cache, nil without one. Only the remote lifecycle uses it: there a
	// repo copy is a placeholder, so ownership of a payload is recorded in the cache's reference
	// index, and the reclaim sweep forgets a payload it deleted.
	refs storageTypes.Cache
}

// newBlobLifecycle picks the lifecycle for the store's driver, once, when the store is created.
func newBlobLifecycle(deps blobLifecycleDeps) blobLifecycle {
	if deps.storeDriver.Name() == storageConstants.LocalStorageDriverName {
		return &localHardlinkBlobLifecycle{
			storeDriver: deps.storeDriver, rootDir: deps.rootDir, metrics: deps.metrics, log: deps.log,
			statFn: os.Stat,
		}
	}

	return &remoteSharedBlobLifecycle{
		storeDriver: deps.storeDriver, rootDir: deps.rootDir, log: deps.log, refs: deps.refs,
		claimWait:      linkerClaimWait,
		deleteDeadline: reclaimDeleteDeadline,
	}
}

// isEmptyContentDigest reports whether digest is the algorithm's hash of zero bytes.
func isEmptyContentDigest(digest godigest.Digest) bool {
	return digest.Algorithm().FromBytes(nil) == digest
}

// holdsWholeCopy reports whether blobPath is there with size bytes, all of a digest's content.
func holdsWholeCopy(storeDriver storageTypes.Driver, blobPath string, size int64) (bool, error) {
	binfo, err := storeDriver.Stat(blobPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		if _, ok := errors.AsType[driver.PathNotFoundError](err); ok {
			return false, nil
		}

		return false, err
	}

	return binfo.Size() == size, nil
}

// uploadDirOf returns the upload dir of the repo holding blobPath, <repo>/blobs/<alg>/<digest>.
// A temp name left there by a crash is an expired upload that GC removes.
func uploadDirOf(blobPath string) string {
	return path.Join(path.Dir(path.Dir(path.Dir(blobPath))), storageConstants.BlobUploadDir)
}

// linkDistinct links dstPath to srcPath unless both name the same path. Remote drivers
// implement Link as writing empty bytes to dstPath, so a self-link would replace the only
// content copy with a placeholder.
func linkDistinct(storeDriver storageTypes.Driver, srcPath, dstPath string) error {
	if path.Clean(srcPath) == path.Clean(dstPath) {
		return nil
	}

	return storeDriver.Link(srcPath, dstPath)
}

type localHardlinkBlobLifecycle struct {
	storeDriver storageTypes.Driver
	rootDir     string
	metrics     monitoring.MetricServer
	log         zlog.Logger
	// statFn reads the hardlink count; os.Stat, overridable in tests so the fallback for
	// platforms that report no count can be driven.
	statFn func(name string) (os.FileInfo, error)
}

func (l *localHardlinkBlobLifecycle) IsPlaceholder(_ godigest.Digest, _ driver.FileInfo) bool {
	return false
}

func (l *localHardlinkBlobLifecycle) LinkBlob(srcPath, dstPath string) error {
	return linkDistinct(l.storeDriver, srcPath, dstPath)
}

func (l *localHardlinkBlobLifecycle) HandOffContent(digest godigest.Digest, fromPath string, fromSize int64,
	toPath string,
) (bool, error) {
	binfo, err := l.storeDriver.Stat(toPath)
	if err != nil {
		return false, err
	}

	// a hardlink keeps the content when another link is deleted
	if !lacksContent(digest, binfo.Size()) || fromSize == 0 {
		return false, nil
	}

	if err := l.storeDriver.Move(fromPath, toPath); err != nil {
		return false, err
	}

	return true, nil
}

func (l *localHardlinkBlobLifecycle) RepairSharedContent(uploadPath, originPath string, recorded []string,
	scan func() ([]string, error),
) error {
	// the inode every copy of the wrong content shares, until each is relinked below
	originInfo, err := l.statFn(originPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		// no origin left to share: nothing but originPath itself to replace
		return l.storeDriver.Move(uploadPath, originPath)
	}

	relinked, err := l.relinkCopiesOf(originInfo, originPath, uploadPath, recorded)
	if err != nil {
		return l.rollBackRelinks(originPath, relinked, err)
	}

	/* Copies the cache does not know, such as one whose record failed to be written, still share
	the old inode. Left there they keep the wrong content, and the new payload's hardlink count
	leaves them out, so its delete could come while they still use the digest. The old inode's
	count tells whether any remain: only then is every repo looked at. */
	if remaining, known := l.otherLinks(originPath); !known || remaining > 0 {
		paths, err := scan()
		if err != nil {
			return l.rollBackRelinks(originPath, relinked, err)
		}

		found, err := l.relinkCopiesOf(originInfo, originPath, uploadPath, paths)
		relinked = append(relinked, found...)

		if err != nil {
			return l.rollBackRelinks(originPath, relinked, err)
		}

		if remaining, known := l.otherLinks(originPath); known && remaining > 0 {
			// not at any repo's path for the digest: nothing serves it, so nothing reads it wrong
			l.log.Warn().Str("origin", originPath).Uint64("links", remaining).Str("component", "dedupe").
				Msg("links to the replaced content were left on it: none is a repo's copy of the digest")
		}
	}

	// last: until now originPath still holds the wrong content, so a failure above is retried
	if err := l.storeDriver.Move(uploadPath, originPath); err != nil {
		return l.rollBackRelinks(originPath, relinked, err)
	}

	l.log.Info().Str("origin", originPath).Int("relinkedCopies", len(relinked)).Str("component", "dedupe").
		Msg("replaced shared content")

	return nil
}

/*
rollBackRelinks undoes a repair that failed part way: each copy it relinked to the new content goes
back to originPath, which still has the old inode, and cause is returned. A retry relinks only the
copies on the old inode, so a copy left on the new one would be repaired but never linked to the
final payload: outside its hardlink count, the payload could be deleted while that copy still uses
the digest. A copy that cannot be rolled back keeps the right content, and the next dedupe walk
links it to the payload.
*/
func (l *localHardlinkBlobLifecycle) rollBackRelinks(originPath string, relinked []string, cause error) error {
	for _, copyPath := range relinked {
		if err := l.relinkAtomically(originPath, copyPath); err != nil {
			l.log.Error().Err(err).Str("copy", copyPath).Str("origin", originPath).Str("component", "dedupe").
				Msg("failed to roll back a copy relinked by a failed repair; the next dedupe walk relinks it")
		}
	}

	if len(relinked) > 0 {
		l.log.Warn().Err(cause).Str("origin", originPath).Int("rolledBack", len(relinked)).
			Str("component", "dedupe").Msg("shared content repair failed; relinked copies rolled back for the retry")
	}

	return cause
}

func (l *localHardlinkBlobLifecycle) SharesContent(filePath string) (bool, error) {
	info, err := l.statFn(filePath)
	if err != nil {
		return false, err
	}

	nLink, ok := hardLinkCount(info)

	// with no count, assume shared: the repair is right for a file of its own too, only slower
	return !ok || nLink > 1, nil
}

// relinkCopiesOf relinks each of paths that is still a hardlink of originInfo, other than
// originPath, to the new content at newPath, and returns the paths it relinked, those relinked
// before a failure included. A path that no longer exists, or that holds other content, is left
// alone.
func (l *localHardlinkBlobLifecycle) relinkCopiesOf(originInfo os.FileInfo, originPath, newPath string,
	paths []string,
) ([]string, error) {
	relinked := []string{}

	for _, copyPath := range paths {
		if path.Clean(copyPath) == path.Clean(originPath) {
			continue
		}

		info, err := l.statFn(copyPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			return relinked, err
		}

		if !os.SameFile(info, originInfo) {
			continue
		}

		if err := l.relinkAtomically(newPath, copyPath); err != nil {
			l.log.Error().Err(err).Str("copy", copyPath).Str("component", "dedupe").
				Msg("failed to relink a copy to the replaced content")

			return relinked, err
		}

		relinked = append(relinked, copyPath)
	}

	return relinked, nil
}

// otherLinks reports how many hardlinks besides path itself its inode has, and whether the
// platform reports a count at all.
func (l *localHardlinkBlobLifecycle) otherLinks(filePath string) (uint64, bool) {
	info, err := l.statFn(filePath)
	if err != nil {
		return 0, false
	}

	nLink, ok := hardLinkCount(info)
	if !ok || nLink == 0 {
		return 0, false
	}

	return nLink - 1, true
}

/*
relinkAtomically makes dstPath a hardlink of srcPath without a moment where dstPath is missing or
partly written: the link is made under a temp name in dstPath's repo upload dir, on the same
filesystem, then renamed over dstPath. dstPath is <repo>/blobs/<algorithm>/<encoded>.
*/
func (l *localHardlinkBlobLifecycle) relinkAtomically(srcPath, dstPath string) error {
	return l.relinkVia(uploadDirOf(dstPath), srcPath, dstPath)
}

// relinkVia is relinkAtomically with the temp link made in uploadDir.
func (l *localHardlinkBlobLifecycle) relinkVia(uploadDir, srcPath, dstPath string) error {
	if err := l.storeDriver.EnsureDir(uploadDir); err != nil {
		return err
	}

	tempID, err := guuid.NewV4()
	if err != nil {
		return err
	}

	tempPath := path.Join(uploadDir, tempID.String())

	if err := l.storeDriver.Link(srcPath, tempPath); err != nil {
		return err
	}

	if err := l.storeDriver.Move(tempPath, dstPath); err != nil {
		// the temp link is a second name for srcPath, never content of its own
		if derr := l.storeDriver.Delete(tempPath); derr != nil && !errclass.IsStorageObjectMissing(derr) {
			l.log.Error().Err(derr).Str("path", tempPath).Msg("failed to remove a temp link")
		}

		return err
	}

	return nil
}

func (l *localHardlinkBlobLifecycle) PromoteCandidate(srcPath, dstPath string, size int64) error {
	if path.Clean(srcPath) == path.Clean(dstPath) {
		return nil
	}

	// Keep a payload that is there already, a hardlink of the same content or not: Link would
	// remove it before linking, so a concurrent mount that has just found it could fail.
	if kept, err := l.keepsPayload(srcPath, dstPath, size); err != nil || kept {
		if kept {
			l.log.Info().Str("src", srcPath).Str("dst", dstPath).Str("component", "dedupe").
				Msg("keeping the global blobstore copy already there")
		}

		return err
	}

	// A wrong copy is replaced by a rename, so dstPath is never missing. The temp link
	// goes in the candidate repo's upload dir, where GC removes one left by a crash; in the
	// blobstore's it would add a link to the payload that no repo copy accounts for.
	return l.relinkVia(uploadDirOf(srcPath), srcPath, dstPath)
}

/*
keepsPayload reports whether the payload at dstPath stays, rather than being replaced by a link to
srcPath's copy of size bytes. A payload on srcPath's inode does, unread. One on another inode must
match its digest: a payload is linked from a repo copy unread when no other copy could be lost by
it, so one an earlier pass left may be corrupt, while srcPath's copy, pushed since with dedupe off,
is right. The callers relink every repo copy to the payload, which would destroy that copy. When
the payload is wrong, srcPath's copy must match in its place, or ErrBadBlob is returned and the
payload is left, for the caller to try another copy.
*/
func (l *localHardlinkBlobLifecycle) keepsPayload(srcPath, dstPath string, size int64) (bool, error) {
	digest := digestOfBlobPath(dstPath)

	// no content to verify, or no digest to verify it against
	if digest == "" || lacksContent(digest, size) {
		return holdsWholeCopy(l.storeDriver, dstPath, size)
	}

	if l.storeDriver.SameFile(srcPath, dstPath) {
		return true, nil
	}

	binfo, err := l.storeDriver.Stat(dstPath)
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		return false, err
	}

	if lacksContent(digest, binfo.Size()) {
		return false, nil
	}

	// whatever its size: a truncated srcPath must not replace a payload that is right
	if matches, err := l.matchesDigest(dstPath, digest); err != nil || matches {
		return matches, err
	}

	matches, err := l.matchesDigest(srcPath, digest)
	if err != nil {
		return false, err
	}

	if !matches {
		l.log.Error().Str("src", srcPath).Str("dst", dstPath).Str("component", "dedupe").
			Msg("neither the global blobstore copy nor the blob to promote matches its digest")

		return false, zerr.ErrBadBlob
	}

	l.log.Warn().Str("src", srcPath).Str("dst", dstPath).Str("component", "dedupe").
		Msg("global blobstore copy does not match its digest, replacing it with a verified repo copy")

	return false, nil
}

// matchesDigest reports whether the file at blobPath has digest's content.
func (l *localHardlinkBlobLifecycle) matchesDigest(blobPath string, digest godigest.Digest) (bool, error) {
	reader, err := l.storeDriver.Reader(blobPath, 0)
	if err != nil {
		return false, err
	}
	defer reader.Close()

	actual, err := digest.Algorithm().FromReader(reader)
	if err != nil {
		return false, err
	}

	return actual == digest, nil
}

/*
RemoveMigratedRepoBlob makes the repo copy a hardlink of the blobstore copy. A copy deduped by an
earlier release shares that inode already. One written while dedupe was off has its own, and
must not keep it until the dedupe walk: the blobstore copy's hardlink count would leave it out,
and deleting the candidate repo's copy would delete the payload while this copy still uses the
digest. The new link is made under a temp name in the repo's upload dir and renamed over the
copy, so that a crash leaves the copy with its content, never missing; a leftover temp is an
expired upload to GC.
*/
func (l *localHardlinkBlobLifecycle) RemoveMigratedRepoBlob(globalBlobPath, repoBlobPath string) error {
	globalInfo, err := l.statFn(globalBlobPath)
	if err != nil {
		return err
	}

	repoInfo, err := l.statFn(repoBlobPath)
	if err != nil {
		// listed, then deleted: nothing to link
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}

		return err
	}

	if os.SameFile(globalInfo, repoInfo) {
		return nil
	}

	return l.relinkAtomically(globalBlobPath, repoBlobPath)
}

func (l *localHardlinkBlobLifecycle) ShouldDeleteGlobalBlob(globalBlobPath string, digest godigest.Digest,
	isDigestReferenced func(godigest.Digest) (bool, error),
) (bool, error) {
	fileInfo, err := l.statFn(globalBlobPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, err
	}

	if nLink, ok := hardLinkCount(fileInfo); ok {
		// the blobstore's own link is the last one left
		return nLink <= 1, nil
	}

	if isDigestReferenced == nil {
		return false, nil
	}

	referenced, err := isDigestReferenced(digest)
	if err != nil {
		return false, err
	}

	return !referenced, nil
}

func (l *localHardlinkBlobLifecycle) IncludeRepoInMountCandidates(repo string) bool {
	return repo != storageConstants.GlobalBlobsRepo
}

func (l *localHardlinkBlobLifecycle) withRefs(_ storageTypes.Cache) blobLifecycle {
	return l
}

func (l *localHardlinkBlobLifecycle) PutBlobRef(_ godigest.Digest, _ string) error {
	return nil
}

func (l *localHardlinkBlobLifecycle) DeleteBlobRef(_ godigest.Digest, _ string) error {
	return nil
}

func (l *localHardlinkBlobLifecycle) ReclaimGlobalBlobs(_ context.Context, _ time.Duration) error {
	return nil
}

// hardLinkCount returns a file's hardlink count where the platform reports one. It reads the
// Nlink field of the platform's stat structure by reflection, so it builds everywhere; where
// there is no such field (Windows) it reports none, and callers fall back to the cache.
func hardLinkCount(fileInfo os.FileInfo) (uint64, bool) {
	stat := reflect.Indirect(reflect.ValueOf(fileInfo.Sys()))
	if !stat.IsValid() || stat.Kind() != reflect.Struct {
		return 0, false
	}

	nLink := stat.FieldByName("Nlink")
	if !nLink.IsValid() || !nLink.CanUint() {
		return 0, false
	}

	return nLink.Uint(), true
}

func (l *localHardlinkBlobLifecycle) ValidateBlobsDir(repoDir string) (bool, error) {
	// Stat, not DirExists: DirExists collapses Transient/Permanent into false, which would
	// soft-skip a live repo from inventory walks as (false, nil).
	blobsInfo, err := l.storeDriver.Stat(path.Join(repoDir, ispec.ImageBlobsDir))
	if err != nil {
		if errclass.IsStorageObjectMissing(err) {
			return false, nil
		}

		if errors.Is(err, zerr.ErrStorageTransient) || errors.Is(err, zerr.ErrStoragePermanent) {
			return false, err
		}

		return false, errclass.MarkTransient(err)
	}

	return blobsInfo.IsDir(), nil
}

func (l *localHardlinkBlobLifecycle) RedirectURL(_ *http.Request, _ func() (string, error)) (string, error) {
	// zot serves local blobs itself; there is no external URL to send a client to
	return "", nil
}

func (l *localHardlinkBlobLifecycle) UpdateStorageUsage(repo string) {
	monitoring.SetStorageUsage(l.metrics, l.rootDir, repo)
}

func (l *localHardlinkBlobLifecycle) DeletesCanDestroySharedContent() bool {
	return false
}

type remoteSharedBlobLifecycle struct {
	storeDriver    storageTypes.Driver
	rootDir        string
	log            zlog.Logger
	refs           storageTypes.Cache
	claimWait      time.Duration // linkerClaimWait, shorter in tests
	deleteDeadline time.Duration // reclaimDeleteDeadline, shorter in tests
}

func (r *remoteSharedBlobLifecycle) IsPlaceholder(digest godigest.Digest, binfo driver.FileInfo) bool {
	return lacksContent(digest, binfo.Size())
}

func (r *remoteSharedBlobLifecycle) LinkBlob(srcPath, dstPath string) error {
	return linkDistinct(r.storeDriver, srcPath, dstPath)
}

func (r *remoteSharedBlobLifecycle) HandOffContent(_ godigest.Digest, fromPath string, _ int64,
	toPath string,
) (bool, error) {
	binfo, err := r.storeDriver.Stat(toPath)
	if err != nil {
		return false, err
	}

	// Any zero-size copy, not only a placeholder: moving onto a copy of the empty digest is
	// as good as deleting fromPath, and saves the separate delete.
	if binfo.Size() != 0 {
		return false, nil
	}

	if err := r.storeDriver.Move(fromPath, toPath); err != nil {
		return false, err
	}

	return true, nil
}

func (r *remoteSharedBlobLifecycle) RepairSharedContent(uploadPath, originPath string, _ []string,
	_ func() ([]string, error),
) error {
	// every placeholder resolves to originPath through the cache, so replacing it repairs them all
	return r.storeDriver.Move(uploadPath, originPath)
}

func (r *remoteSharedBlobLifecycle) SharesContent(_ string) (bool, error) {
	return false, nil
}

func (r *remoteSharedBlobLifecycle) PromoteCandidate(srcPath, dstPath string, size int64) error {
	// Keep a payload that is there already: an interrupted upgrade, or another instance's
	// restore, left it, and placeholders may be reading it.
	if kept, err := holdsWholeCopy(r.storeDriver, dstPath, size); err != nil || kept {
		if kept {
			r.log.Info().Str("src", srcPath).Str("dst", dstPath).Str("component", "dedupe").
				Msg("keeping the global blobstore copy already there")
		}

		return err
	}

	stagingID, err := guuid.NewV4()
	if err != nil {
		return err
	}

	/* Staged, then moved over dstPath whole: a Writer on dstPath itself would expose the copy
	in progress, and on Azure it deletes the object first, so readers of a copy that is there
	with the wrong size, or that another instance restores meanwhile, would find it missing or
	partial. The staging object is in the candidate repo's upload dir, where GC removes one a
	crash leaves. */
	stagingPath := path.Join(uploadDirOf(srcPath), stagingID.String())

	digest := digestOfBlobPath(dstPath)

	copied, copiedDigest, err := r.copyBlob(srcPath, stagingPath, digest)
	if err != nil {
		return err
	}

	/* Published only once it matches. Upgrade passes of instances starting together each choose
	their candidates before any replaces a repo copy with a placeholder, so srcPath may have been
	emptied since by another pass, which published the payload first: moving its copy over dstPath
	would then replace that payload with nothing, and every copy left would be empty. A copy whose
	bytes do not match its digest must not become the content every copy reads either. A digest
	with no content to find has nothing to verify, nor one whose path names no valid digest. */
	if !lacksContent(digest, size) && (copied != size || (digest != "" && copiedDigest != digest)) {
		if derr := r.storeDriver.Delete(stagingPath); derr != nil && !errclass.IsStorageObjectMissing(derr) {
			r.log.Error().Err(derr).Str("path", stagingPath).Msg("failed to remove a staged blob copy")
		}

		// the source was emptied by another pass, which published the payload first
		if kept, err := holdsWholeCopy(r.storeDriver, dstPath, size); err != nil || kept {
			return err
		}

		r.log.Error().Str("src", srcPath).Str("dst", dstPath).Int64("size", copied).Int64("expectedSize", size).
			Str("component", "dedupe").Msg("blob to promote does not match its digest")

		return zerr.ErrBadBlob
	}

	if err := r.storeDriver.Move(stagingPath, dstPath); err != nil {
		if derr := r.storeDriver.Delete(stagingPath); derr != nil && !errclass.IsStorageObjectMissing(derr) {
			r.log.Error().Err(derr).Str("path", stagingPath).Msg("failed to remove a staged blob copy")
		}

		return err
	}

	/* The move is a copy on most backends, and on Azure not an atomic one: the destination is a
	committed zero-length blob until the copy completes, and an aborted copy leaves it so. A copy
	still pending only replaces a payload that was missing or had the wrong size, which reads
	already miss on (see lacksContent), so no reader loses content it had. But the driver can return
	with the copy aborted and no error (maxretries -1), and the payload must not then be taken for
	published: checked, and a copy not whole fails the promotion for the caller to retry. */
	kept, err := holdsWholeCopy(r.storeDriver, dstPath, size)
	if err != nil {
		return err
	}

	if !kept {
		r.log.Error().Str("src", srcPath).Str("dst", dstPath).Int64("expectedSize", size).Str("component", "dedupe").
			Msg("promoted global blobstore copy is not whole after the move")

		return zerr.ErrStorageTransient
	}

	return nil
}

// copyBlob streams srcPath into a new object at dstPath, and returns the number of bytes copied
// and, for a valid digest, their digest under its algorithm.
func (r *remoteSharedBlobLifecycle) copyBlob(srcPath, dstPath string, digest godigest.Digest,
) (int64, godigest.Digest, error) {
	// a copy, not a Move: the repo copy at srcPath is still served until it is replaced
	blobReader, err := r.storeDriver.Reader(srcPath, 0)
	if err != nil {
		return 0, "", err
	}

	blobWriter, err := r.storeDriver.Writer(dstPath, false)
	if err != nil {
		if closeErr := blobReader.Close(); closeErr != nil {
			r.log.Error().Err(closeErr).Msg("failed to close blob reader")
		}

		return 0, "", err
	}

	var (
		dst      io.Writer = blobWriter
		digester godigest.Digester
	)

	if digest != "" {
		digester = digest.Algorithm().Digester()
		dst = io.MultiWriter(blobWriter, digester.Hash())
	}

	copied, err := io.Copy(dst, blobReader)
	if err != nil {
		r.abortWrite(blobWriter, blobReader)

		return 0, "", err
	}

	if err := blobWriter.Commit(context.Background()); err != nil {
		r.abortWrite(blobWriter, blobReader)

		return 0, "", err
	}

	if err := blobReader.Close(); err != nil {
		if closeErr := blobWriter.Close(); closeErr != nil {
			r.log.Error().Err(closeErr).Msg("failed to close blob writer")
		}

		return 0, "", err
	}

	var copiedDigest godigest.Digest
	if digester != nil {
		copiedDigest = digester.Digest()
	}

	return copied, copiedDigest, blobWriter.Close()
}

// digestOfBlobPath returns the digest a blob path <...>/blobs/<algorithm>/<encoded> names, or ""
// when it names no valid digest of an available algorithm.
func digestOfBlobPath(blobPath string) godigest.Digest {
	digest := godigest.NewDigestFromEncoded(godigest.Algorithm(path.Base(path.Dir(blobPath))), path.Base(blobPath))
	if digest.Validate() != nil || !digest.Algorithm().Available() {
		return ""
	}

	return digest
}

// abortWrite cleans up after copyBlob's copy or commit failed. Every step is best
// effort, but a failure is logged, since it can leave a partial object behind.
func (r *remoteSharedBlobLifecycle) abortWrite(blobWriter driver.FileWriter, blobReader io.ReadCloser) {
	if err := blobWriter.Cancel(context.Background()); err != nil {
		r.log.Error().Err(err).Msg("failed to cancel blob writer")
	}

	if err := blobReader.Close(); err != nil {
		r.log.Error().Err(err).Msg("failed to close blob reader")
	}

	if err := blobWriter.Close(); err != nil {
		r.log.Error().Err(err).Msg("failed to close blob writer")
	}
}

func (r *remoteSharedBlobLifecycle) RemoveMigratedRepoBlob(globalBlobPath, repoBlobPath string) error {
	binfo, err := r.storeDriver.Stat(repoBlobPath)
	if err != nil {
		// A migration re-run after a crash, or a repo deleted meanwhile, may find the copy gone,
		// which a driver may report as a plain PathNotFoundError: there is nothing to give up.
		if errclass.IsStorageObjectMissing(err) {
			return nil
		}

		if _, ok := errors.AsType[driver.PathNotFoundError](err); ok {
			return nil
		}

		return err
	}

	// already a placeholder, as later copies of an earlier release, or a re-run, left it
	if binfo.Size() == 0 {
		return nil
	}

	// a remote Link writes an empty object: the copy becomes a placeholder of the payload
	return linkDistinct(r.storeDriver, globalBlobPath, repoBlobPath)
}

// ShouldDeleteGlobalBlob never says yes remotely: other instances may be linking the payload,
// so only the reclaim sweep deletes it.
func (r *remoteSharedBlobLifecycle) ShouldDeleteGlobalBlob(_ string, _ godigest.Digest,
	_ func(godigest.Digest) (bool, error),
) (bool, error) {
	return false, nil
}

func (r *remoteSharedBlobLifecycle) IncludeRepoInMountCandidates(repo string) bool {
	return repo != storageConstants.GlobalBlobsRepo
}

func (r *remoteSharedBlobLifecycle) withRefs(refs storageTypes.Cache) blobLifecycle {
	batched := *r
	batched.refs = refs

	return &batched
}

func (r *remoteSharedBlobLifecycle) PutBlobRef(digest godigest.Digest, blobPath string) error {
	// without a cache there is no index, and no other instance to coordinate with
	if r.refs == nil {
		return nil
	}

	if blobPath == path.Join(r.rootDir, storageConstants.GlobalBlobsRepo, ispec.ImageBlobsDir,
		digest.Algorithm().String(), digest.Encoded()) {
		// the payload itself is recorded as present, not as an owner
		return r.refs.RecordGlobal(digest)
	}

	// Known limitation, scale-out only: an instance deleting this same path can still remove the
	// reference added here, since a reference names only a path. See DeleteBlobRef.
	deadline := time.Now().Add(r.claimWait)

	for {
		err := r.refs.AddReference(digest, blobPath)
		if !errors.Is(err, zerr.ErrDigestClaimed) {
			return err
		}

		// a sweep is deleting the payload: once it finishes, the push promotes its own upload
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %w", zerr.ErrStorageTransient, err)
		}

		time.Sleep(linkerClaimPoll)
	}
}

func (r *remoteSharedBlobLifecycle) ValidateBlobsDir(_ string) (bool, error) {
	return true, nil
}

func (r *remoteSharedBlobLifecycle) RedirectURL(req *http.Request, blobPath func() (string, error)) (string, error) {
	contentPath, err := blobPath()
	if err != nil {
		return "", err
	}

	redirectURL, err := r.storeDriver.RedirectURL(req, contentPath)
	if err != nil {
		return "", mapStorageErr(err)
	}

	return redirectURL, nil
}

func (r *remoteSharedBlobLifecycle) UpdateStorageUsage(_ string) {}

func (r *remoteSharedBlobLifecycle) DeletesCanDestroySharedContent() bool {
	return true
}
