package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
	zlog "zotregistry.dev/zot/v2/pkg/log"
	"zotregistry.dev/zot/v2/pkg/storage/errclass"
	"zotregistry.dev/zot/v2/pkg/storage/retryread"
	storageTypes "zotregistry.dev/zot/v2/pkg/storage/types"
)

const (
	colImageNameIndex = iota
	colTagIndex
	colStatusIndex
	colAffectedBlobIndex
	colErrorIndex
)

const (
	imageNameWidth    = 32
	tagWidth          = 24
	statusWidth       = 8
	affectedBlobWidth = 64
	errorWidth        = 8

	statusAffected = "affected"
	statusOK       = "ok"
)

type ScrubImageResult struct {
	ImageName    string `json:"imageName"`
	Tag          string `json:"tag"`
	Status       string `json:"status"`
	AffectedBlob string `json:"affectedBlob"`
	Error        string `json:"error"`
}

type ScrubResults struct {
	ScrubResults []ScrubImageResult `json:"scrubResults"`
}

func (sc StoreController) CheckAllBlobsIntegrity(ctx context.Context) (ScrubResults, error) {
	results := ScrubResults{}

	imageStoreList := make(map[string]storageTypes.ImageStore)
	if sc.SubStore != nil {
		imageStoreList = sc.SubStore
	}

	imageStoreList[""] = sc.DefaultStore

	for _, imgStore := range imageStoreList {
		imgStoreResults, err := checkImageStoreBlobsIntegrity(ctx, imgStore, sc.log)
		if err != nil {
			return results, err
		}

		results.ScrubResults = append(results.ScrubResults, imgStoreResults...)
	}

	return results, nil
}

func CheckImageStoreBlobsIntegrity(ctx context.Context, imgStore storageTypes.ImageStore) ([]ScrubImageResult, error) {
	return checkImageStoreBlobsIntegrity(ctx, imgStore, zlog.Logger{})
}

func checkImageStoreBlobsIntegrity(ctx context.Context, imgStore storageTypes.ImageStore,
	log zlog.Logger,
) ([]ScrubImageResult, error) {
	results := []ScrubImageResult{}

	readStore := retryread.NewStore(ctx, imgStore, log, "scrub-enumerator")
	repos, err := readStore.GetRepositories()
	if err != nil {
		return results, err
	}

	for _, repo := range repos {
		imageResults, err := checkRepo(ctx, repo, imgStore, log)
		if err != nil {
			return results, err
		}

		results = append(results, imageResults...)
	}

	return results, nil
}

// CheckRepo is the main entry point for the scrub task
// We aim for eventual consistency (locks, etc) since this task contends with data path.
func CheckRepo(ctx context.Context, imageName string, imgStore storageTypes.ImageStore) ([]ScrubImageResult, error) {
	return checkRepo(ctx, imageName, imgStore, zlog.Logger{})
}

// CheckRepoWithLogger is the logger-aware entry point used by the scheduled
// scrub task so retry outcomes remain visible in the normal scrub log stream.
func CheckRepoWithLogger(ctx context.Context, imageName string, imgStore storageTypes.ImageStore,
	log zlog.Logger,
) ([]ScrubImageResult, error) {
	return checkRepo(ctx, imageName, imgStore, log)
}

func checkRepo(ctx context.Context, imageName string, imgStore storageTypes.ImageStore,
	log zlog.Logger,
) ([]ScrubImageResult, error) {
	results := []ScrubImageResult{}
	readStore := retryread.NewStore(ctx, imgStore, log, "scrub")

	// getIndex holds the lock
	indexContent, err := getIndex(imageName, readStore)
	if err != nil {
		return results, err
	}

	var index ispec.Index
	if err := json.Unmarshal(indexContent, &index); err != nil {
		return results, zerr.ErrRepoNotFound
	}

	scrubbedManifests := make(map[godigest.Digest]ScrubImageResult)

	for _, manifest := range index.Manifests {
		if zcommon.IsContextDone(ctx) {
			return results, ctx.Err()
		}

		tag := manifest.Annotations[ispec.AnnotationRefName]

		// checkImage holds the lock
		layers, err := checkImage(manifest, readStore, imageName, tag, scrubbedManifests)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return results, ctxErr
		}

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return results, err
		}

		if err == nil && len(layers) > 0 {
			// CheckLayers doesn't use locks
			// Only update result if current status is not "affected" to preserve subject/blob issues
			currentRes, exists := scrubbedManifests[manifest.Digest]

			imgRes, layerErr := checkLayers(imageName, tag, layers, readStore)
			if errors.Is(layerErr, context.Canceled) || errors.Is(layerErr, context.DeadlineExceeded) {
				return results, layerErr
			}

			if ctxErr := ctx.Err(); ctxErr != nil {
				return results, ctxErr
			}

			if !exists || currentRes.Status != statusAffected {
				scrubbedManifests[manifest.Digest] = imgRes
			}
		}

		// Soft-skip only true absence of a top-level listed descriptor (concurrent
		// delete after index snapshot). Transient/Permanent and nested blob issues
		// are recorded as affected.
		if !errors.Is(err, zerr.ErrManifestNotFound) {
			if res, ok := scrubbedManifests[manifest.Digest]; ok {
				results = append(results, res)
			}
		}
	}

	return results, nil
}

func checkImage(
	manifest ispec.Descriptor, imgStore storageTypes.ImageStore, imageName, tag string,
	scrubbedManifests map[godigest.Digest]ScrubImageResult,
) ([]ispec.Descriptor, error) {
	var (
		results []ispec.Descriptor
		readErr error
	)

	err := imgStore.WithRepoReadLock(imageName, func() error {
		manifestContent, err := imgStore.GetBlobContent(imageName, manifest.Digest)
		if err != nil {
			readErr = err

			return err
		}

		results, err = scrubManifest(manifest, imgStore, imageName, tag, manifestContent, scrubbedManifests)

		return err
	})
	if readErr != nil {
		// Top-level index.json entries (manifests / indexes) may vanish between
		// the index snapshot and this read when GC/deletes race scrub. Soft-skip
		// only classified Missing there. Transient/Permanent must still be reported —
		// they are not "deleted", and nested config/layer Missing stays affected
		// inside scrubManifest (parent was successfully read).
		if errclass.IsStorageObjectMissing(readErr) {
			return []ispec.Descriptor{}, zerr.ErrManifestNotFound
		}

		scrubbedManifests[manifest.Digest] = getResult(imageName, tag, manifest.Digest, readErr)

		return []ispec.Descriptor{}, readErr
	}

	if err != nil {
		return []ispec.Descriptor{}, err
	}

	return results, nil
}

func getIndex(imageName string, imgStore storageTypes.ImageStore) ([]byte, error) {
	var indexContent []byte

	err := imgStore.WithRepoReadLock(imageName, func() error {
		// check image structure / layout
		ok, err := imgStore.ValidateRepo(imageName)
		if err != nil {
			return err
		}

		if !ok {
			return zerr.ErrRepoBadLayout
		}

		// check "index.json" content
		indexContent, err = imgStore.GetIndexContent(imageName)

		return err
	})
	if err != nil {
		return []byte{}, err
	}

	return indexContent, nil
}

func scrubManifest(
	manifest ispec.Descriptor, imgStore storageTypes.ImageStore, imageName, tag string,
	manifestContent []byte, scrubbedManifests map[godigest.Digest]ScrubImageResult,
) ([]ispec.Descriptor, error) {
	layers := []ispec.Descriptor{}

	res, ok := scrubbedManifests[manifest.Digest]
	if ok {
		scrubbedManifests[manifest.Digest] = newScrubImageResult(imageName, tag, res.Status,
			res.AffectedBlob, res.Error)

		return layers, nil
	}

	switch {
	case compat.IsImageIndexMediaType(manifest.MediaType):
		var idx ispec.Index
		if err := json.Unmarshal(manifestContent, &idx); err != nil {
			imgRes := getResult(imageName, tag, manifest.Digest, zerr.ErrBadBlobDigest)
			scrubbedManifests[manifest.Digest] = imgRes

			return layers, err
		}

		// check all manifests
		indexAffected := false

		for _, man := range idx.Manifests {
			buf, err := imgStore.GetBlobContent(imageName, man.Digest)
			if err != nil {
				// Preserve the classified read error. Missing → continue other children;
				// Transient/Permanent → affected with the real storage error (not BadBlobDigest).
				imgRes := getResult(imageName, tag, man.Digest, err)
				scrubbedManifests[man.Digest] = imgRes
				scrubbedManifests[manifest.Digest] = imgRes

				if errclass.IsBlobUnavailable(err) {
					indexAffected = true

					continue
				}

				return layers, err
			}

			layersToScrub, err := scrubManifest(man, imgStore, imageName, tag, buf, scrubbedManifests)
			if err == nil {
				layers = append(layers, layersToScrub...)
			}

			// if the manifest is affected then this index is also affected; keep walking
			// siblings so every listed arch/attestation child is scrubbed in this pass
			if scrubbedManifests[man.Digest].Error != "" {
				mRes := scrubbedManifests[man.Digest]

				scrubbedManifests[manifest.Digest] = newScrubImageResult(imageName, tag, mRes.Status,
					mRes.AffectedBlob, mRes.Error)
				indexAffected = true

				continue
			}
		}

		// at this point, before starting to check the subject, mark index as ok only if not affected
		// Also check if result was already set to avoid overwriting "affected" status
		currentIndexRes, indexResExists := scrubbedManifests[manifest.Digest]
		if !indexAffected && (!indexResExists || currentIndexRes.Status != statusAffected) {
			scrubbedManifests[manifest.Digest] = getResult(imageName, tag, "", nil)
		}

		// check subject if exists
		if idx.Subject != nil {
			buf, err := imgStore.GetBlobContent(imageName, idx.Subject.Digest)
			if err != nil {
				// Preserve the classified read error (Missing / Transient / Permanent);
				// do not rewrite storage failures as digest corruption.
				imgRes := getResult(imageName, tag, idx.Subject.Digest, err)
				scrubbedManifests[idx.Subject.Digest] = imgRes
				scrubbedManifests[manifest.Digest] = imgRes

				return layers, err
			}

			layersToScrub, err := scrubManifest(*idx.Subject, imgStore, imageName, tag, buf, scrubbedManifests)
			if err == nil {
				layers = append(layers, layersToScrub...)
			}

			subjectRes := scrubbedManifests[idx.Subject.Digest]

			// Only update index status if it's not already "affected" to preserve missing manifest/blob issues
			currentIndexRes, indexResExists := scrubbedManifests[manifest.Digest]
			if !indexResExists || currentIndexRes.Status != statusAffected {
				scrubbedManifests[manifest.Digest] = newScrubImageResult(imageName, tag, subjectRes.Status,
					subjectRes.AffectedBlob, subjectRes.Error)
			}

			return layers, err
		}

		return layers, nil
	case compat.IsImageManifestMediaType(manifest.MediaType):
		affectedBlob, man, err := CheckManifestAndConfig(imageName, manifest, manifestContent, imgStore)
		if err == nil {
			layers = append(layers, man.Layers...)
		}

		scrubbedManifests[manifest.Digest] = getResult(imageName, tag, affectedBlob, err)

		// if integrity ok then check subject if exists
		if err == nil && man.Subject != nil {
			buf, err := imgStore.GetBlobContent(imageName, man.Subject.Digest)
			if err != nil {
				// Preserve the classified read error (Missing / Transient / Permanent);
				// do not rewrite storage failures as digest corruption.
				imgRes := getResult(imageName, tag, man.Subject.Digest, err)
				scrubbedManifests[man.Subject.Digest] = imgRes
				scrubbedManifests[manifest.Digest] = imgRes

				return layers, err
			}

			layersToScrub, err := scrubManifest(*man.Subject, imgStore, imageName, tag, buf, scrubbedManifests)
			if err == nil {
				layers = append(layers, layersToScrub...)
			}

			subjectRes := scrubbedManifests[man.Subject.Digest]

			scrubbedManifests[manifest.Digest] = newScrubImageResult(imageName, tag, subjectRes.Status,
				subjectRes.AffectedBlob, subjectRes.Error)

			return layers, err
		}

		return layers, err
	default:
		scrubbedManifests[manifest.Digest] = getResult(imageName, tag, manifest.Digest, zerr.ErrBadManifest)

		return layers, zerr.ErrBadManifest
	}
}

func CheckManifestAndConfig(
	imageName string, manifestDesc ispec.Descriptor, manifestContent []byte, imgStore storageTypes.ImageStore,
) (godigest.Digest, ispec.Manifest, error) {
	if !compat.IsImageManifestMediaType(manifestDesc.MediaType) {
		return manifestDesc.Digest, ispec.Manifest{}, zerr.ErrBadManifest
	}

	var manifest ispec.Manifest

	err := json.Unmarshal(manifestContent, &manifest)
	if err != nil {
		return manifestDesc.Digest, ispec.Manifest{}, zerr.ErrBadManifest
	}

	if err := imgStore.VerifyBlobDigestValue(imageName, manifestDesc.Digest); err != nil {
		return manifestDesc.Digest, ispec.Manifest{}, err
	}

	configContent, err := imgStore.GetBlobContent(imageName, manifest.Config.Digest)
	if err != nil {
		return manifest.Config.Digest, ispec.Manifest{}, err
	}

	var config ispec.Image

	err = json.Unmarshal(configContent, &config)
	if err != nil {
		return manifest.Config.Digest, ispec.Manifest{}, zerr.ErrBadConfig
	}

	if err := imgStore.VerifyBlobDigestValue(imageName, manifest.Config.Digest); err != nil {
		return manifest.Config.Digest, ispec.Manifest{}, err
	}

	return "", manifest, nil
}

func CheckLayers(
	imageName, tagName string, layers []ispec.Descriptor, imgStore storageTypes.ImageStore,
) ScrubImageResult {
	imageRes, _ := checkLayers(imageName, tagName, layers, imgStore)

	return imageRes
}

func checkLayers(
	imageName, tagName string, layers []ispec.Descriptor, imgStore storageTypes.ImageStore,
) (ScrubImageResult, error) {
	imageRes := ScrubImageResult{}

	for _, layer := range layers {
		if err := imgStore.VerifyBlobDigestValue(imageName, layer.Digest); err != nil {
			imageRes = getResult(imageName, tagName, layer.Digest, err)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return imageRes, err
			}

			break
		}

		imageRes = getResult(imageName, tagName, "", nil)
	}

	return imageRes, nil
}

func getResult(imageName, tag string, affectedBlobDigest godigest.Digest, err error) ScrubImageResult {
	if err != nil {
		return newScrubImageResult(imageName, tag, statusAffected, affectedBlobDigest.Encoded(), err.Error())
	}

	return newScrubImageResult(imageName, tag, statusOK, "", "")
}

func newScrubImageResult(imageName, tag, status, affectedBlob, err string) ScrubImageResult {
	return ScrubImageResult{
		ImageName:    imageName,
		Tag:          tag,
		Status:       status,
		AffectedBlob: affectedBlob,
		Error:        err,
	}
}

func getScrubTableWriter(writer io.Writer) *tablewriter.Table {
	symbols := tw.NewSymbolCustom("Spaces").
		WithRow("").
		WithColumn(" ").
		WithTopLeft("").
		WithTopMid("").
		WithTopRight("").
		WithMidLeft("").
		WithCenter("").
		WithMidRight("").
		WithBottomLeft("").
		WithBottomMid("").
		WithBottomRight("")

	table := tablewriter.NewWriter(writer)

	// Configure table using the new builder pattern
	table.Options(
		tablewriter.WithRendition(tw.Rendition{
			Borders: tw.Border{
				Left:   tw.Off,
				Right:  tw.Off,
				Top:    tw.Off,
				Bottom: tw.Off,
			},
			Symbols: symbols,
			Settings: tw.Settings{
				Separators: tw.Separators{
					ShowHeader:     tw.Off,
					ShowFooter:     tw.Off,
					BetweenRows:    tw.Off,
					BetweenColumns: tw.On,
				},
			},
		}),
		tablewriter.WithPadding(tw.Padding{
			Left:  "",
			Right: "",
		}),
		tablewriter.WithHeaderAlignment(tw.AlignLeft),
		tablewriter.WithRowAlignment(tw.AlignLeft),
	)

	return table
}

const tableCols = 5

func printScrubTableHeader(table *tablewriter.Table) {
	row := make([]string, tableCols)

	row[colImageNameIndex] = "REPOSITORY"
	row[colTagIndex] = "TAG"
	row[colStatusIndex] = "STATUS"
	row[colAffectedBlobIndex] = "AFFECTED BLOB"
	row[colErrorIndex] = "ERROR"

	table.Append(row) //nolint:errcheck
}

func (results ScrubResults) PrintScrubResults(resultWriter io.Writer) {
	var builder strings.Builder

	table := getScrubTableWriter(&builder)
	printScrubTableHeader(table)

	imageNameLen := len("REPOSITORY")
	tagLen := len("TAG")
	errorLen := len("ERROR")

	for _, imageResult := range results.ScrubResults {
		imageNameLen = max(imageNameLen, len(imageResult.ImageName))
		tagLen = max(tagLen, len(imageResult.Tag))
		errorLen = max(errorLen, len(imageResult.Error))

		row := make([]string, tableCols)
		row[colImageNameIndex] = imageResult.ImageName
		row[colTagIndex] = imageResult.Tag
		row[colStatusIndex] = imageResult.Status
		row[colAffectedBlobIndex] = imageResult.AffectedBlob
		row[colErrorIndex] = imageResult.Error

		table.Append(row) //nolint:errcheck
	}

	imageNameLen = min(imageNameLen, imageNameWidth)
	tagLen = min(tagLen, tagWidth)

	table.Options(
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().
			Set(colImageNameIndex, imageNameLen).
			Set(colTagIndex, tagLen).
			Set(colStatusIndex, statusWidth).
			Set(colAffectedBlobIndex, affectedBlobWidth).
			Set(colErrorIndex, errorLen)),
	)

	table.Render() //nolint:errcheck
	fmt.Fprint(resultWriter, builder.String())
}
