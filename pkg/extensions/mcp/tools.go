package mcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/99designs/gqlgen/graphql"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	godigest "github.com/opencontainers/go-digest"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/extensions/search/convert"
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

			// The search converters report non-fatal problems, such as an inconsistent image
			// history, as GraphQL errors, and need a GraphQL response context to collect them.
			ctx = graphql.WithResponseContext(ctx, graphql.DefaultErrorPresenter, graphql.DefaultRecover)

			ctx, cancel := context.WithTimeout(ctx, env.limits.callTimeout)
			defer cancel()

			output, err := handler(ctx, env, input)

			// Not every metadata lookup observes the deadline, so check it once more: a call that ran
			// past limits.callTimeout fails rather than returning late.
			if ctxErr := ctx.Err(); err == nil && ctxErr != nil {
				err = fmt.Errorf("%w: the call exceeded limits.callTimeout", ctxErr)
			}

			event := env.log.Info()
			if err != nil {
				event = env.log.Warn().Err(err)
			}

			event.Str("component", "mcp").Str("tool", tool.Name).Str("identity", callerName(env.uac)).
				Bool("success", err == nil).Dur("latency", time.Since(start)).Msg("mcp tool call")

			// These problems concern fields that MCP does not return, so they are logged only.
			for _, gqlErr := range graphql.GetErrors(ctx) {
				env.log.Warn().Str("component", "mcp").Str("tool", tool.Name).Str("error", gqlErr.Message).
					Msg("incomplete image metadata")
			}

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

	// SearchRepos only returns the repositories the caller can read, with their relevance rank.
	repoMetaList, err := env.metaDB.SearchRepos(ctx, input.Query)
	if err != nil {
		return output, err
	}

	output.Total = len(repoMetaList)
	output.Truncated = len(repoMetaList) > limit

	// Select the page by relevance, then by name, before loading any image metadata, so that the cost
	// of a call grows with the limit and not with the number of matching repositories.
	slices.SortFunc(repoMetaList, func(left, right mTypes.RepoMeta) int {
		return cmp.Or(cmp.Compare(left.Rank, right.Rank), strings.Compare(left.Name, right.Name))
	})

	page := repoMetaList[:min(len(repoMetaList), limit)]

	imageMetaMap, err := env.metaDB.FilterImageMeta(ctx, mTypes.GetLatestImageDigests(page))
	if err != nil {
		return output, err
	}

	// Vulnerability data is not computed.
	for _, repoMeta := range page {
		result := toRepositoryResult(convert.RepoMeta2RepoSummary(ctx, repoMeta, imageMetaMap), env.limits.maxResults)

		// SearchRepos checks access to the repository only; leave out a newest image whose tag
		// the caller's policy conditions do not let it read.
		if result.NewestImage != nil &&
			!env.uac.CanOnResource(constants.ReadPermission, result.Name, result.NewestImage.Tag) {
			result.NewestImage = nil
		}

		output.Repositories = append(output.Repositories, result)
	}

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

	repoMeta, err := readableRepoMeta(ctx, env, repo, ref)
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

	return toGetImageOutput(summaries[0], env.limits.maxResults), nil
}

func listReferrers(ctx context.Context, env *toolEnv, input ListReferrersInput) (ListReferrersOutput, error) {
	output := ListReferrersOutput{Image: input.Image, Referrers: []ReferrerResult{}}

	repo, ref, isTag, err := parseImageReference(input.Image)
	if err != nil {
		return output, err
	}

	repoMeta, err := readableRepoMeta(ctx, env, repo, ref)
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

// readableRepoMeta returns the metadata of repo if the caller can read reference in it. Access is
// checked before the lookup, against the reference so that policy conditions on req.tag or req.digest
// apply, and a missing image and an inaccessible one cannot be told apart.
func readableRepoMeta(ctx context.Context, env *toolEnv, repo, reference string) (mTypes.RepoMeta, error) {
	if !env.uac.CanOnResource(constants.ReadPermission, repo, reference) {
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
