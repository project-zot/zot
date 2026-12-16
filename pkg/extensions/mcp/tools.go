package mcp

import (
	"context"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/search/convert"
	"zotregistry.dev/zot/v2/pkg/extensions/search/pagination"
	"zotregistry.dev/zot/v2/pkg/log"
	mTypes "zotregistry.dev/zot/v2/pkg/meta/types"
	zreg "zotregistry.dev/zot/v2/pkg/regexp"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
)

const maxQueryLength = 256

// SearchImagesInput is the input of search_images.
type SearchImagesInput struct {
	Query string `json:"query"           jsonschema:"repository name or keyword to search for"`
	Limit int    `json:"limit,omitempty" jsonschema:"maximum number of repositories to return, 1 to 100, default 20"`
}

// GetImageInput is the input of get_image.
type GetImageInput struct {
	Image string `json:"image" jsonschema:"image reference as repository:tag"`
}

// ListReferrersInput is the input of list_referrers.
type ListReferrersInput struct {
	Image         string   `json:"image"                   jsonschema:"repository:tag or repository@digest"`
	ArtifactTypes []string `json:"artifactTypes,omitempty" jsonschema:"only return referrers of these artifact types"`
}

// toolEnv holds what a tool needs to answer one request on behalf of one caller.
type toolEnv struct {
	metaDB mTypes.MetaDB
	uac    *reqCtx.UserAccessControl
	limits limits
	log    log.Logger
}

// addTool registers a read-only tool whose handler runs with the caller's identity, under the
// configured timeout, and whose outcome is logged.
func addTool[In, Out any](server *gomcp.Server, env *toolEnv, tool *gomcp.Tool,
	handler func(ctx context.Context, env *toolEnv, input In) (Out, error),
) {
	openWorld := false
	tool.Annotations = &gomcp.ToolAnnotations{
		Title:          tool.Title,
		ReadOnlyHint:   true,
		IdempotentHint: true,
		OpenWorldHint:  &openWorld,
	}

	gomcp.AddTool(server, tool,
		func(ctx context.Context, _ *gomcp.CallToolRequest, input In) (*gomcp.CallToolResult, Out, error) {
			start := time.Now()

			ctx = env.uac.DeriveContext(ctx)

			ctx, cancel := context.WithTimeout(ctx, env.limits.callTimeout)
			defer cancel()

			output, err := handler(ctx, env, input)

			event := env.log.Info()
			if err != nil {
				event = env.log.Warn().Err(err)
			}

			event.Str("component", "mcp").Str("tool", tool.Name).Str("identity", callerName(env.uac)).
				Bool("success", err == nil).Dur("latency", time.Since(start)).Msg("mcp tool call")

			return nil, output, err
		})
}

func callerName(uac *reqCtx.UserAccessControl) string {
	if uac.IsAnonymous() {
		return "anonymous"
	}

	return uac.GetUsername()
}

// registerTools adds the enabled tools of the catalog to server.
func registerTools(server *gomcp.Server, env *toolEnv, enabled []string) {
	if slices.Contains(enabled, SearchImagesTool) {
		addTool(server, env, &gomcp.Tool{
			Name:  SearchImagesTool,
			Title: "Search images",
			Description: "Search the repositories you can read by name or keyword. Returns each repository's " +
				"newest image, last update, platforms and size.",
		}, searchImages)
	}

	if slices.Contains(enabled, GetImageTool) {
		addTool(server, env, &gomcp.Tool{
			Name:  GetImageTool,
			Title: "Get image",
			Description: "Describe one tagged image: digest, media type, per-platform manifests, size, push " +
				"time, descriptive annotations and signatures. Use this tool to check whether an image is signed.",
		}, getImage)
	}

	if slices.Contains(enabled, ListReferrersTool) {
		addTool(server, env, &gomcp.Tool{
			Name:  ListReferrersTool,
			Title: "List referrers",
			Description: "List the OCI referrers of an image, such as SBOMs and attestations. Not a complete " +
				"signature check: use get_image to find out whether an image is signed.",
		}, listReferrers)
	}
}

func searchImages(ctx context.Context, env *toolEnv, input SearchImagesInput) (SearchImagesOutput, error) {
	output := SearchImagesOutput{Repositories: []RepositoryResult{}}

	if input.Query == "" || utf8.RuneCountInString(input.Query) > maxQueryLength {
		return output, fmt.Errorf("%w: query must have between 1 and %d characters",
			zerr.ErrMCPInvalidArgument, maxQueryLength)
	}

	limit, err := env.limits.resolveLimit(input.Limit)
	if err != nil {
		return output, err
	}

	// SearchRepos only returns the repositories the caller can read.
	repoMetaList, err := env.metaDB.SearchRepos(ctx, input.Query)
	if err != nil {
		return output, err
	}

	imageMetaMap, err := env.metaDB.FilterImageMeta(ctx, mTypes.GetLatestImageDigests(repoMetaList))
	if err != nil {
		return output, err
	}

	// The page is cut before enrichment, and vulnerability data is skipped.
	summaries, pageInfo, err := convert.PaginatedRepoMeta2RepoSummaries(ctx, repoMetaList, imageMetaMap,
		mTypes.Filter{}, pagination.PageInput{Limit: limit, SortBy: pagination.Relevance}, nil,
		convert.SkipQGLField{Vulnerabilities: true})
	if err != nil {
		return output, err
	}

	for _, summary := range summaries {
		output.Repositories = append(output.Repositories, toRepositoryResult(summary))
	}

	output.Total = pageInfo.TotalCount
	output.Truncated = pageInfo.TotalCount > len(output.Repositories)

	return output, nil
}

func getImage(ctx context.Context, env *toolEnv, input GetImageInput) (GetImageOutput, error) {
	repo, ref, isTag, err := parseImageReference(input.Image)
	if err != nil {
		return GetImageOutput{}, err
	}

	if !isTag {
		return GetImageOutput{}, fmt.Errorf("%w: image must be repository:tag", zerr.ErrMCPInvalidArgument)
	}

	repoMeta, err := readableRepoMeta(ctx, env, repo)
	if err != nil {
		return GetImageOutput{}, imageNotFound(input.Image)
	}

	descriptor, ok := repoMeta.Tags[ref]
	if !ok {
		return GetImageOutput{}, imageNotFound(input.Image)
	}

	repoMeta.Tags = map[mTypes.Tag]mTypes.Descriptor{ref: descriptor}

	imageMetaMap, err := env.metaDB.FilterImageMeta(ctx, []string{descriptor.Digest})
	if err != nil {
		return GetImageOutput{}, err
	}

	summaries := convert.RepoMeta2ImageSummaries(ctx, repoMeta, imageMetaMap,
		convert.SkipQGLField{Vulnerabilities: true}, nil)
	if len(summaries) == 0 {
		return GetImageOutput{}, imageNotFound(input.Image)
	}

	return toGetImageOutput(summaries[0]), nil
}

func listReferrers(ctx context.Context, env *toolEnv, input ListReferrersInput) (ListReferrersOutput, error) {
	output := ListReferrersOutput{Image: input.Image, Referrers: []ReferrerResult{}}

	repo, ref, isTag, err := parseImageReference(input.Image)
	if err != nil {
		return output, err
	}

	repoMeta, err := readableRepoMeta(ctx, env, repo)
	if err != nil {
		return output, imageNotFound(input.Image)
	}

	digest := ref

	if isTag {
		descriptor, ok := repoMeta.Tags[ref]
		if !ok {
			return output, imageNotFound(input.Image)
		}

		digest = descriptor.Digest
	}

	referrers, err := env.metaDB.GetReferrersInfo(repo, godigest.Digest(digest), input.ArtifactTypes)
	if err != nil {
		return output, err
	}

	output.Digest = digest
	output.Total = len(referrers)
	output.Truncated = len(referrers) > env.limits.maxResults

	for _, referrer := range referrers[:min(len(referrers), env.limits.maxResults)] {
		output.Referrers = append(output.Referrers, ReferrerResult{
			ArtifactType: referrer.ArtifactType,
			MediaType:    referrer.MediaType,
			Digest:       referrer.Digest,
			SizeBytes:    int64(referrer.Size),
			Annotations:  sanitizeAnnotations(referrer.Annotations),
		})
	}

	return output, nil
}

// readableRepoMeta returns the metadata of repo if the caller can read it. Access is checked before
// the lookup so that a missing repository and an inaccessible one cannot be told apart.
func readableRepoMeta(ctx context.Context, env *toolEnv, repo string) (mTypes.RepoMeta, error) {
	if ok, err := reqCtx.RepoIsUserAvailable(ctx, repo); !ok || err != nil {
		return mTypes.RepoMeta{}, zerr.ErrMCPRepoNotFound
	}

	return env.metaDB.GetRepoMeta(ctx, repo)
}

// parseImageReference splits repository:tag or repository@digest and validates both parts.
func parseImageReference(image string) (string, string, bool, error) {
	repo, ref, isTag, err := zcommon.GetRepoReference(image)
	if err != nil || !zreg.FullNameRegexp.MatchString(repo) {
		return "", "", false, fmt.Errorf("%w: %q is not a valid repository:tag or repository@digest reference",
			zerr.ErrMCPInvalidArgument, image)
	}

	if isTag && !zreg.TagRegexp.MatchString(ref) {
		return "", "", false, fmt.Errorf("%w: %q is not a valid tag", zerr.ErrMCPInvalidArgument, ref)
	}

	if !isTag {
		if _, err := godigest.Parse(ref); err != nil {
			return "", "", false, fmt.Errorf("%w: %q is not a valid digest", zerr.ErrMCPInvalidArgument, ref)
		}
	}

	return repo, ref, isTag, nil
}

func imageNotFound(image string) error {
	return fmt.Errorf("%w: %s, use search_images to find the repositories and tags you can read",
		zerr.ErrMCPImageNotFound, image)
}
