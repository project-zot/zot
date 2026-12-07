//go:build search

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/dustin/go-humanize"
	jsoniter "github.com/json-iterator/go"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
	godigest "github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"gopkg.in/yaml.v3"

	zerr "zotregistry.dev/zot/v2/errors"
	"zotregistry.dev/zot/v2/pkg/api/constants"
	"zotregistry.dev/zot/v2/pkg/common"
	"zotregistry.dev/zot/v2/pkg/compat"
)

const (
	jsonFormat = "json"
	yamlFormat = "yaml"
	ymlFormat  = "yml"
)

type SearchService interface { //nolint:interfacebloat
	getImagesGQL(ctx context.Context, config SearchConfig, username, password string,
		imageName string) (*common.ImageListResponse, error)
	getImagesForDigestGQL(ctx context.Context, config SearchConfig, username, password string,
		digest string) (*common.ImagesForDigest, error)
	getCveByImageGQL(ctx context.Context, config SearchConfig, username, password,
		imageName string, searchedCVE string) (*cveResult, error)
	getTagsForCVEGQL(ctx context.Context, config SearchConfig, username, password, repo,
		cveID string) (*common.ImagesForCve, error)
	getFixedTagsForCVEGQL(ctx context.Context, config SearchConfig, username, password, imageName,
		cveID string) (*common.ImageListWithCVEFixedResponse, error)
	getDerivedImageListGQL(ctx context.Context, config SearchConfig, username, password string,
		derivedImage string) (*common.DerivedImageListResponse, error)
	getBaseImageListGQL(ctx context.Context, config SearchConfig, username, password string,
		baseImage string) (*common.BaseImageListResponse, error)
	getReferrersGQL(ctx context.Context, config SearchConfig, username, password string,
		repo, digest string) (*common.ReferrersResp, error)
	getCVEDiffListGQL(ctx context.Context, config SearchConfig, username, password string,
		minuend, subtrahend ImageIdentifier,
	) (*cveDiffListResp, error)
	globalSearchGQL(ctx context.Context, config SearchConfig, username, password string,
		query string) (*common.GlobalSearch, error)

	getAllImages(ctx context.Context, config SearchConfig, username, password string,
		channel chan stringResult, wtgrp *sync.WaitGroup)
	getImagesByDigest(ctx context.Context, config SearchConfig, username, password, digest string,
		channel chan stringResult, wtgrp *sync.WaitGroup)
	getRepos(ctx context.Context, config SearchConfig, username, password string,
		channel chan stringResult, wtgrp *sync.WaitGroup)
	getImageByName(ctx context.Context, config SearchConfig, username, password, imageName string,
		channel chan stringResult, wtgrp *sync.WaitGroup)
	getReferrers(ctx context.Context, config SearchConfig, username, password string, repo, digest string,
	) (referrersResult, error)
	getHTTPClient() *HTTPClient
}

type SearchConfig struct {
	SearchService SearchService
	ServURL       string
	User          string
	OutputFormat  string
	SortBy        string
	VerifyTLS     bool
	FixedFlag     bool
	Verbose       bool
	Debug         bool
	ResultWriter  io.Writer
	Spinner       spinnerState
}

type searchService struct {
	httpClient *HTTPClient
}

func NewSearchService() SearchService {
	return &searchService{
		httpClient: NewHTTPClient(),
	}
}

// getHTTPClient returns the HTTP client manager for this service instance.
func (service *searchService) getHTTPClient() *HTTPClient {
	return service.httpClient
}

func (service *searchService) getDerivedImageListGQL(
	ctx context.Context, config SearchConfig, username, password string,
	derivedImage string,
) (*common.DerivedImageListResponse, error) {
	query := fmt.Sprintf(`
		{
			DerivedImageList(image:%s, requestedPage: {sortBy: %s}){
				Results{
					RepoName Tag
					Digest
					MediaType
					Manifests {
						Digest
						ConfigDigest
						Size
						Platform {Os Arch}
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
					LastUpdated
					Size
					IsSigned
				}
			}
		}`, gqlString(derivedImage), Flag2SortCriteria(config.SortBy))

	result := &common.DerivedImageListResponse{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getReferrersGQL(ctx context.Context, config SearchConfig, username, password string,
	repo, digest string,
) (*common.ReferrersResp, error) {
	query := fmt.Sprintf(`
		{
			Referrers( repo: %s, digest: %s ){
				ArtifactType,
				Digest,
				MediaType,
				Size,
				Annotations{
					Key
					Value
				}
			}
		}`, gqlString(repo), gqlString(digest))

	result := &common.ReferrersResp{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getCVEDiffListGQL(ctx context.Context, config SearchConfig, username, password string,
	minuend, subtrahend ImageIdentifier,
) (*cveDiffListResp, error) {
	minuendInput := getImageInput(minuend)
	subtrahendInput := getImageInput(subtrahend)
	query := fmt.Sprintf(`
		{
			CVEDiffListForImages( minuend: %s, subtrahend: %s ) {
				Minuend {Repo Tag Digest Platform {Os Arch}}
				Subtrahend {Repo Tag Digest Platform {Os Arch}}
				CVEList {
					Id Title Description Severity Reference 
					PackageList {Name PackagePath InstalledVersion FixedVersion}
				} 
				Summary {
					Count UnknownCount LowCount MediumCount HighCount CriticalCount
				} 
				Page {TotalCount ItemCount}
			}
		}`, minuendInput, subtrahendInput)

	result := &cveDiffListResp{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func gqlString(value string) string {
	quoted, _ := jsoniter.ConfigCompatibleWithStandardLibrary.MarshalToString(value)

	return quoted
}

func getImageInput(img ImageIdentifier) string {
	platform := ""
	if img.Platform != nil {
		platform = fmt.Sprintf(`, Platform: {Os: %s, Arch: %s}`, gqlString(img.Platform.Os), gqlString(img.Platform.Arch))
	}

	return fmt.Sprintf(`{Repo: %s, Tag: %s, Digest: %s%s}`,
		gqlString(img.Repo), gqlString(img.Tag), gqlString(img.Digest), platform)
}

func (service *searchService) globalSearchGQL(ctx context.Context, config SearchConfig, username, password string,
	query string,
) (*common.GlobalSearch, error) {
	GQLQuery := fmt.Sprintf(`
		{
			GlobalSearch(query:%s, requestedPage: {sortBy: %s}){
				Images {
					RepoName
					Tag
					MediaType
					Digest
					Size
					IsSigned
					LastUpdated
					Manifests {
						Digest
						ConfigDigest
						Platform {Os Arch}
						Size
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
				}
				Repos {
					Name
					Platforms { Os Arch }
					LastUpdated
					Size
					DownloadCount
					StarCount
				}
			}
		}`, gqlString(query), Flag2SortCriteria(config.SortBy))

	result := &common.GlobalSearchResultResp{}

	err := service.makeGraphQLQuery(ctx, config, username, password, GQLQuery, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return &result.GlobalSearch, nil
}

func (service *searchService) getBaseImageListGQL(ctx context.Context, config SearchConfig, username, password string,
	baseImage string,
) (*common.BaseImageListResponse, error) {
	query := fmt.Sprintf(`
		{
			BaseImageList(image:%s, requestedPage: {sortBy: %s}){
				Results{
					RepoName Tag
					Digest
					MediaType
					Manifests {
						Digest
						ConfigDigest
						Size
						Platform {Os Arch}
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
					LastUpdated
					Size
					IsSigned
				}
			}
		}`, gqlString(baseImage), Flag2SortCriteria(config.SortBy))

	result := &common.BaseImageListResponse{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getImagesGQL(ctx context.Context, config SearchConfig, username, password string,
	imageName string,
) (*common.ImageListResponse, error) {
	query := fmt.Sprintf(`
	{
		ImageList(repo: %s, requestedPage: {sortBy: %s}) {
			Results {
				RepoName Tag
				Digest
				MediaType
				Manifests {
					Digest
					ConfigDigest
					Size
					Platform {Os Arch}
					IsSigned
					Layers {Size Digest}
					LastUpdated
				}
				LastUpdated
				Size
				IsSigned
			}
		}
	}`, gqlString(imageName), Flag2SortCriteria(config.SortBy))
	result := &common.ImageListResponse{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getImagesForDigestGQL(ctx context.Context, config SearchConfig, username, password string,
	digest string,
) (*common.ImagesForDigest, error) {
	query := fmt.Sprintf(`
	{
		ImageListForDigest(id: %s, requestedPage: {sortBy: %s}) {
			Results {
				RepoName Tag
				Digest
				MediaType
				Manifests {
					Digest
					ConfigDigest
					Size
					Platform {Os Arch}
					IsSigned
					Layers {Size Digest}
					LastUpdated
				}
				LastUpdated
				Size
				IsSigned
			}
		}
	}`, gqlString(digest), Flag2SortCriteria(config.SortBy))
	result := &common.ImagesForDigest{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getCveByImageGQL(ctx context.Context, config SearchConfig, username, password,
	imageName, searchedCVE string,
) (*cveResult, error) {
	query := fmt.Sprintf(`
	{
		CVEListForImage (image:%s, searchedCVE:%s, requestedPage: {sortBy: %s}) {
			Tag
			CVEList {
				Id Title Severity Description
				PackageList {Name PackagePath InstalledVersion FixedVersion}
			}
			Summary {
				Count UnknownCount LowCount MediumCount HighCount CriticalCount MaxSeverity
			}
		}
	}`, gqlString(imageName), gqlString(searchedCVE), Flag2SortCriteria(config.SortBy))
	result := &cveResult{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getTagsForCVEGQL(ctx context.Context, config SearchConfig,
	username, password, repo, cveID string,
) (*common.ImagesForCve, error) {
	query := fmt.Sprintf(`
		{
			ImageListForCVE(id: %s, requestedPage: {sortBy: %s}) {
				Results {
					RepoName Tag
					Digest
					MediaType
					Manifests {
						Digest
						ConfigDigest
						Size
						Platform {Os Arch}
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
					LastUpdated
					Size
					IsSigned
				}
			}
		}`,
		gqlString(cveID), Flag2SortCriteria(config.SortBy))
	result := &common.ImagesForCve{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	if repo == "" {
		return result, nil
	}

	// Pre-allocate filtered results slice with estimated capacity
	filteredResults := &common.ImagesForCve{}
	filteredResults.Results = make([]common.ImageSummary, 0, len(result.Results))

	for _, image := range result.Results {
		if image.RepoName == repo {
			filteredResults.Results = append(filteredResults.Results, image)
		}
	}

	return filteredResults, nil
}

func (service *searchService) getFixedTagsForCVEGQL(ctx context.Context, config SearchConfig,
	username, password, imageName, cveID string,
) (*common.ImageListWithCVEFixedResponse, error) {
	query := fmt.Sprintf(`
		{
			ImageListWithCVEFixed(id: %s, image: %s) {
				Results {
					RepoName Tag
					Digest
					MediaType
					Manifests {
						Digest
						ConfigDigest
						Size
						Platform {Os Arch}
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
					LastUpdated
					Size
					IsSigned
				}
			}
		}`,
		gqlString(cveID), gqlString(imageName))

	result := &common.ImageListWithCVEFixedResponse{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if errResult := checkResultGraphQLQuery(ctx, err, result.Errors); errResult != nil {
		return nil, errResult
	}

	return result, nil
}

func (service *searchService) getReferrers(ctx context.Context, config SearchConfig, username, password string,
	repo, digest string,
) (referrersResult, error) {
	referrersEndpoint, err := combineServerAndEndpointURL(config.ServURL,
		fmt.Sprintf("/v2/%s/referrers/%s", repo, digest))
	if err != nil {
		if common.IsContextDone(ctx) {
			return referrersResult{}, nil
		}

		return referrersResult{}, err
	}

	referrerResp := &ispec.Index{}

	_, err = service.httpClient.makeGETRequest(ctx, referrersEndpoint, username, password, config.VerifyTLS,
		config.Debug, &referrerResp, config.ResultWriter)
	if err != nil {
		if common.IsContextDone(ctx) {
			return referrersResult{}, nil
		}

		return referrersResult{}, err
	}

	// Pre-allocate referrers list with known capacity
	referrersList := make(referrersResult, 0, len(referrerResp.Manifests))

	for _, referrer := range referrerResp.Manifests {
		referrersList = append(referrersList, common.Referrer{
			ArtifactType: referrer.ArtifactType,
			Digest:       referrer.Digest.String(),
			Size:         int(referrer.Size),
		})
	}

	return referrersList, nil
}

func (service *searchService) getImageByName(ctx context.Context, config SearchConfig,
	username, password, imageName string, rch chan stringResult, wtgrp *sync.WaitGroup,
) {
	defer wtgrp.Done()
	defer close(rch)

	var localWg sync.WaitGroup
	rlim := newSmoothRateLimiter(&localWg, rch)

	localWg.Add(1)

	go rlim.startRateLimiter(ctx)
	localWg.Add(1)

	go service.getImage(ctx, config, username, password, imageName, rch, &localWg, rlim)

	localWg.Wait()
}

func (service *searchService) getAllImages(ctx context.Context, config SearchConfig, username, password string,
	rch chan stringResult, wtgrp *sync.WaitGroup,
) {
	defer wtgrp.Done()
	defer close(rch)

	catalog := &catalogResponse{}

	catalogEndPoint, err := combineServerAndEndpointURL(config.ServURL, fmt.Sprintf("%s%s",
		constants.RoutePrefix, constants.ExtCatalogPrefix))
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	_, err = service.httpClient.makeGETRequest(ctx, catalogEndPoint, username, password, config.VerifyTLS,
		config.Debug, catalog, config.ResultWriter)
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	var localWg sync.WaitGroup

	rlim := newSmoothRateLimiter(&localWg, rch)

	localWg.Add(1)

	go rlim.startRateLimiter(ctx)

	for _, repo := range catalog.Repositories {
		localWg.Add(1)

		go service.getImage(ctx, config, username, password, repo, rch, &localWg, rlim)
	}

	localWg.Wait()
}

func (service *searchService) getImage(ctx context.Context, config SearchConfig, username, password, imageName string,
	rch chan stringResult, wtgrp *sync.WaitGroup, pool *requestsPool,
) {
	defer wtgrp.Done()

	repo, imageTag := common.GetImageDirAndTag(imageName)

	tagListEndpoint, err := combineServerAndEndpointURL(config.ServURL, fmt.Sprintf("/v2/%s/tags/list", repo))
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	tagList := &tagListResp{}

	_, err = service.httpClient.makeGETRequest(ctx, tagListEndpoint, username, password, config.VerifyTLS,
		config.Debug, &tagList, config.ResultWriter)
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	for _, tag := range tagList.Tags {
		// check if it's an image or a signature
		// we don't want to show signatures in cli responses; malformed lookalikes such as
		// "sha256-abc.sig" are ordinary tags on the server, so they are listed too
		if common.IsCosignSignature(tag) {
			continue
		}

		shouldMatchTag := imageTag != ""
		matchesTag := tag == imageTag

		// when the tag is empty we match everything
		if shouldMatchTag && !matchesTag {
			continue
		}

		wtgrp.Add(1)

		go addManifestCallToPool(ctx, config, pool, username, password, repo, tag, rch, wtgrp)
	}
}

func (service *searchService) getImagesByDigest(ctx context.Context, config SearchConfig, username,
	password string, digest string, rch chan stringResult, wtgrp *sync.WaitGroup,
) {
	defer wtgrp.Done()
	defer close(rch)

	query := fmt.Sprintf(
		`{
			ImageListForDigest(id: %s) {
				Results {
					RepoName Tag
					Digest
					MediaType
					Manifests {
						Digest
						ConfigDigest
						Size
						Platform {Os Arch}
						IsSigned
						Layers {Size Digest}
						LastUpdated
					}
					LastUpdated
					Size
					IsSigned
				}
			}
		}`,
		gqlString(digest))

	result := &common.ImagesForDigest{}

	err := service.makeGraphQLQuery(ctx, config, username, password, query, result)
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	if result.Errors != nil {
		var errBuilder strings.Builder

		for _, err := range result.Errors {
			fmt.Fprintln(&errBuilder, err.Message)
		}

		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", errors.New(errBuilder.String())} //nolint: err113

		return
	}

	var localWg sync.WaitGroup

	rlim := newSmoothRateLimiter(&localWg, rch)
	localWg.Add(1)

	go rlim.startRateLimiter(ctx)

	for _, image := range result.Results {
		localWg.Add(1)

		go addManifestCallToPool(ctx, config, rlim, username, password, image.RepoName, image.Tag, rch, &localWg)
	}

	localWg.Wait()
}

// Query using GQL, the query string is passed as a parameter
// errors are returned in the stringResult channel, the unmarshalled payload is in resultPtr.
func (service *searchService) makeGraphQLQuery(ctx context.Context,
	config SearchConfig, username, password, query string,
	resultPtr any,
) error {
	endPoint, err := combineServerAndEndpointURL(config.ServURL, constants.FullSearchPrefix)
	if err != nil {
		return err
	}

	err = service.httpClient.makeGraphQLRequest(ctx, endPoint, query, username, password, config.VerifyTLS,
		config.Debug, resultPtr, config.ResultWriter)
	if err != nil {
		return err
	}

	return nil
}

func checkResultGraphQLQuery(ctx context.Context, err error, resultErrors []common.ErrorGQL,
) error {
	if err != nil {
		if common.IsContextDone(ctx) {
			return nil //nolint:nilnil
		}

		return err
	}

	if resultErrors != nil {
		var errBuilder strings.Builder

		for _, error := range resultErrors {
			fmt.Fprintln(&errBuilder, error.Message)
		}

		if common.IsContextDone(ctx) {
			return nil
		}

		//nolint: err113
		return errors.New(errBuilder.String())
	}

	return nil
}

func addManifestCallToPool(ctx context.Context, config SearchConfig, pool *requestsPool,
	username, password, imageName, tagName string, rch chan stringResult, wtgrp *sync.WaitGroup,
) {
	defer wtgrp.Done()

	manifestEndpoint, err := combineServerAndEndpointURL(config.ServURL,
		fmt.Sprintf("/v2/%s/manifests/%s", imageName, tagName))
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}
	}

	job := httpJob{
		url:       manifestEndpoint,
		username:  username,
		imageName: imageName,
		password:  password,
		tagName:   tagName,
		config:    config,
	}

	wtgrp.Add(1)
	pool.submitJob(&job)
}

type cveResult struct {
	Errors []common.ErrorGQL `json:"errors"`
	Data   cveData           `json:"data"`
}

type tagListResp struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

//nolint:tagliatelle // graphQL schema
type packageList struct {
	Name             string `json:"Name"`
	PackagePath      string `json:"PackagePath"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
}

//nolint:tagliatelle // graphQL schema
type cve struct {
	ID          string        `json:"Id"`
	Severity    string        `json:"Severity"`
	Title       string        `json:"Title"`
	Description string        `json:"Description"`
	PackageList []packageList `json:"PackageList"`
}

type cveDiffListResp struct {
	Data   cveDiffResultsForImages `json:"data"`
	Errors []common.ErrorGQL       `json:"errors"`
}

type cveDiffResultsForImages struct {
	CveDiffResult cveDiffResult `json:"cveDiffListForImages"`
}

type cveDiffResult struct {
	Minuend    ImageIdentifier                  `json:"minuend"`
	Subtrahend ImageIdentifier                  `json:"subtrahend"`
	CVEList    []cve                            `json:"cveList"`
	Summary    common.ImageVulnerabilitySummary `json:"summary"`
}

//nolint:tagliatelle // graphQL schema
type cveListForImage struct {
	Tag     string                           `json:"Tag"`
	CVEList []cve                            `json:"CVEList"`
	Summary common.ImageVulnerabilitySummary `json:"Summary"`
}

//nolint:tagliatelle // graphQL schema
type cveData struct {
	CVEListForImage cveListForImage `json:"cveListForImage"`
}

func (cve cveResult) string(format string, verbose bool) (string, error) {
	switch strings.ToLower(format) {
	case "", defaultOutputFormat:
		{
			var out string
			if verbose {
				out = cve.stringPlainTextDetailed()
			} else {
				out = cve.stringPlainText()
			}

			return out, nil
		}
	case jsonFormat:
		return cve.stringJSON()
	case ymlFormat, yamlFormat:
		return cve.stringYAML()
	default:
		return "", zerr.ErrInvalidOutputFormat
	}
}

func (cve cveResult) stringPlainTextDetailed() string {
	var builder strings.Builder

	for _, cveListItem := range cve.Data.CVEListForImage.CVEList {
		cveDesc := strings.TrimSpace(cveListItem.Description)
		if len(cveDesc) == 0 {
			cveDesc = "Not Specified"
		}
		cveMetaData := fmt.Sprintf(
			"%s\nSeverity: %s\nTitle: %s\nDescription:\n%s\n\n",
			cveListItem.ID, cveListItem.Severity, cveListItem.Title, cveDesc,
		)
		fmt.Fprint(&builder, cveMetaData)
		fmt.Fprint(&builder, "Vulnerable Packages:\n")

		for _, pkg := range cveListItem.PackageList {
			pkgMetaData := fmt.Sprintf(
				" Package Name: %s\n Package Path: %s\n Installed Version: %s\n Fixed Version: %s\n\n",
				pkg.Name, pkg.PackagePath, pkg.InstalledVersion, pkg.FixedVersion,
			)
			fmt.Fprint(&builder, pkgMetaData)
		}

		if len(cveListItem.PackageList) == 0 {
			fmt.Fprintf(&builder, "No Vulnerable Packages\n\n")
		}

		fmt.Fprint(&builder, "\n")
	}

	return builder.String()
}

func (cve cveResult) stringPlainText() string {
	var builder strings.Builder

	table := getCVETableWriter(&builder)

	for _, cveListItem := range cve.Data.CVEListForImage.CVEList {
		id := ellipsize(cveListItem.ID, cveIDWidth, ellipsis)
		title := ellipsize(cveListItem.Title, cveTitleWidth, ellipsis)
		severity := ellipsize(cveListItem.Severity, cveSeverityWidth, ellipsis)
		row := make([]string, 3) //nolint:mnd
		row[colCVEIDIndex] = id
		row[colCVESeverityIndex] = severity
		row[colCVETitleIndex] = title

		table.Append(row) //nolint:errcheck

		for _, pkg := range cveListItem.PackageList {
			pkgRow := generateTableRowForVulnerablePackage(pkg)
			table.Append(pkgRow) //nolint:errcheck
		}
	}

	table.Render() //nolint:errcheck

	return builder.String()
}

func generateTableRowForVulnerablePackage(pkg packageList) []string {
	row := make([]string, cveColTotalCount)
	pkgName := ellipsize(pkg.Name, cveVulnPkgNameWidth, ellipsis)
	pkgPath := "-"

	if pkg.PackagePath != "" {
		pkgPath = ellipsize(pkg.PackagePath, cveVulnPkgPathWidth, ellipsis)
	}
	pkgInstalledVer := ellipsize(pkg.InstalledVersion, cveVulnPkgInstalledVerWidth, ellipsis)
	pkgFixedVer := ellipsize(pkg.FixedVersion, cveVulnPkgFixedVerWidth, ellipsis)

	row[colCVEVulnPkgNameIndex] = pkgName
	row[colCVEVulnPkgPathIndex] = pkgPath
	row[colCVEVulnPkgInstalledVerIndex] = pkgInstalledVer
	row[colCVEVulnPkgFixedVerIndex] = pkgFixedVer

	return row
}

func (cve cveResult) stringJSON() (string, error) {
	// Output is in json lines format - do not indent, append new line after json
	json := jsoniter.ConfigCompatibleWithStandardLibrary

	body, err := json.Marshal(cve.Data.CVEListForImage)
	if err != nil {
		return "", err
	}

	return string(body) + "\n", nil
}

func (cve cveResult) stringYAML() (string, error) {
	// Output will be a multidoc yaml - use triple-dash to indicate a new document
	body, err := yaml.Marshal(&cve.Data.CVEListForImage)
	if err != nil {
		return "", err
	}

	return "---\n" + string(body), nil
}

type referrersResult []common.Referrer

func (ref referrersResult) string(format string, maxArtifactTypeLen int) (string, error) {
	switch strings.ToLower(format) {
	case "", defaultOutputFormat:
		return ref.stringPlainText(maxArtifactTypeLen)
	case jsonFormat:
		return ref.stringJSON()
	case ymlFormat, yamlFormat:
		return ref.stringYAML()
	default:
		return "", zerr.ErrInvalidOutputFormat
	}
}

func (ref referrersResult) stringPlainText(maxArtifactTypeLen int) (string, error) {
	var builder strings.Builder

	maxDigestWidth := digestWidth
	// Pre-allocate rows slice with known capacity
	rows := make([][]string, 0, len(ref))

	for _, referrer := range ref {
		artifactType := ellipsize(referrer.ArtifactType, maxArtifactTypeLen, ellipsis)
		size := ellipsize(humanize.Bytes(uint64(referrer.Size)), sizeWidth, ellipsis) //nolint:gosec,lll // refererrer.Size should >= 0

		if len(referrer.Digest) > maxDigestWidth {
			maxDigestWidth = len(referrer.Digest)
		}

		row := make([]string, refRowWidth)
		row[refArtifactTypeIndex] = artifactType
		row[refDigestIndex] = referrer.Digest
		row[refSizeIndex] = size

		rows = append(rows, row) //nolint:errcheck
	}

	table := getCommonTableWriter(&builder)
	table.Options(
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().
			Set(refArtifactTypeIndex, maxArtifactTypeLen).
			Set(refDigestIndex, maxDigestWidth).
			Set(refSizeIndex, sizeWidth)),
	)

	for _, row := range rows {
		table.Append(row) //nolint:errcheck
	}

	table.Render() //nolint:errcheck

	return builder.String(), nil
}

func (ref referrersResult) stringJSON() (string, error) {
	// Output is in json lines format - do not indent, append new line after json
	json := jsoniter.ConfigCompatibleWithStandardLibrary

	body, err := json.Marshal(ref)
	if err != nil {
		return "", err
	}

	return string(body) + "\n", nil
}

func (ref referrersResult) stringYAML() (string, error) {
	// Output will be a multidoc yaml - use triple-dash to indicate a new document
	body, err := yaml.Marshal(ref)
	if err != nil {
		return "", err
	}

	return "---\n" + string(body), nil
}

type repoStruct common.RepoSummary

func (repo repoStruct) string(format string, maxImgNameLen, maxTimeLen int, verbose bool) (string, error) { //nolint: lll
	switch strings.ToLower(format) {
	case "", defaultOutputFormat:
		return repo.stringPlainText(maxImgNameLen, maxTimeLen, verbose)
	case jsonFormat:
		return repo.stringJSON()
	case ymlFormat, yamlFormat:
		return repo.stringYAML()
	default:
		return "", zerr.ErrInvalidOutputFormat
	}
}

func (repo repoStruct) stringPlainText(repoMaxLen, maxTimeLen int, verbose bool) (string, error) {
	var builder strings.Builder

	table := getCommonTableWriter(&builder)
	table.Options(
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().
			Set(repoNameIndex, repoMaxLen).
			Set(repoSizeIndex, sizeWidth).
			Set(repoLastUpdatedIndex, maxTimeLen).
			Set(repoDownloadsIndex, downloadsWidth).
			Set(repoStarsIndex, signedWidth).
			Set(repoPlatformsIndex, platformWidth)),
	)

	repoSize, err := strconv.Atoi(repo.Size)
	if err != nil {
		return "", err
	}

	repoName := repo.Name
	repoLastUpdated := repo.LastUpdated
	repoDownloads := repo.DownloadCount
	repoStars := repo.StarCount
	repoPlatforms := repo.Platforms

	row := make([]string, repoRowWidth)
	row[repoNameIndex] = repoName
	row[repoSizeIndex] = ellipsize(strings.ReplaceAll(humanize.Bytes(uint64(repoSize)), " ", ""), sizeWidth, ellipsis) //nolint:gosec,lll // ignore overflow
	row[repoLastUpdatedIndex] = repoLastUpdated.String()
	row[repoDownloadsIndex] = strconv.Itoa(repoDownloads)
	row[repoStarsIndex] = strconv.Itoa(repoStars)

	if verbose && len(repoPlatforms) > 0 {
		row[repoPlatformsIndex] = getPlatformStr(repoPlatforms[0])
		repoPlatforms = repoPlatforms[1:]
	}

	table.Append(row) //nolint:errcheck

	if verbose {
		for _, platform := range repoPlatforms {
			row := make([]string, repoRowWidth)

			row[repoPlatformsIndex] = getPlatformStr(platform)

			table.Append(row) //nolint:errcheck
		}
	}

	table.Render() //nolint:errcheck

	return builder.String(), nil
}

func (repo repoStruct) stringJSON() (string, error) {
	// Output is in json lines format - do not indent, append new line after json
	json := jsoniter.ConfigCompatibleWithStandardLibrary

	body, err := json.Marshal(repo)
	if err != nil {
		return "", err
	}

	return string(body) + "\n", nil
}

func (repo repoStruct) stringYAML() (string, error) {
	// Output will be a multidoc yaml - use triple-dash to indicate a new document
	body, err := yaml.Marshal(&repo)
	if err != nil {
		return "", err
	}

	return "---\n" + string(body), nil
}

type imageStruct common.ImageSummary

func (img imageStruct) string(format string, maxImgNameLen, maxTagLen, maxPlatformLen int, verbose bool) (string, error) { //nolint: lll
	switch strings.ToLower(format) {
	case "", defaultOutputFormat:
		return img.stringPlainText(maxImgNameLen, maxTagLen, maxPlatformLen, verbose)
	case jsonFormat:
		return img.stringJSON()
	case ymlFormat, yamlFormat:
		return img.stringYAML()
	default:
		return "", zerr.ErrInvalidOutputFormat
	}
}

func (img imageStruct) stringPlainText(maxImgNameLen, maxTagLen, maxPlatformLen int, verbose bool) (string, error) {
	var builder strings.Builder

	tagLen := max(len("TAG"), maxTagLen, tagWidth)
	imageNameLen := max(len("REPOSITORY"), maxImgNameLen, imageNameWidth)
	platformLen := max(len("OS/ARCH"), maxPlatformLen, platformWidth)
	configLen := configWidth
	layersLen := layersWidth

	if !verbose {
		// Ths hides the columns effectively, 0 links the neighboring columns together
		configLen = 1
		layersLen = 1
	}

	table := getCommonTableWriter(&builder)
	table.Options(
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().
			Set(colImageNameIndex, imageNameLen).
			Set(colTagIndex, tagLen).
			Set(colPlatformIndex, platformLen).
			Set(colDigestIndex, digestWidth).
			Set(colSizeIndex, sizeWidth).
			Set(colIsSignedIndex, isSignedWidth).
			Set(colConfigIndex, configLen).
			Set(colLayersIndex, layersLen)),
	)

	var imageName, tagName string

	imageName = img.RepoName
	tagName = img.Tag

	err := addImageToTable(table, &img, imageName, tagName, verbose)
	if err != nil {
		return "", err
	}

	table.Render() //nolint:errcheck

	return builder.String(), nil
}

func addImageToTable(table *tablewriter.Table, img *imageStruct,
	imageName, tagName string, verbose bool,
) error {
	switch {
	case compat.IsImageManifestMediaType(img.MediaType):
		return addManifestToTable(table, imageName, tagName, &img.Manifests[0], verbose)
	case compat.IsImageIndexMediaType(img.MediaType):
		return addImageIndexToTable(table, img, imageName, tagName, verbose)
	}

	return nil
}

func addImageIndexToTable(table *tablewriter.Table, img *imageStruct,
	imageName, tagName string, verbose bool,
) error {
	indexDigest, err := godigest.Parse(img.Digest)
	if err != nil {
		return fmt.Errorf("error parsing index digest %s: %w", indexDigest, err)
	}
	row := make([]string, rowWidth)
	row[colImageNameIndex] = imageName
	row[colTagIndex] = tagName
	row[colDigestIndex] = ellipsize(indexDigest.Encoded(), digestWidth, "")
	row[colPlatformIndex] = "*"

	imgSize, _ := strconv.ParseUint(img.Size, 10, 64)
	row[colSizeIndex] = ellipsize(strings.ReplaceAll(humanize.Bytes(imgSize), " ", ""), sizeWidth, ellipsis)
	row[colIsSignedIndex] = strconv.FormatBool(img.IsSigned)

	if verbose {
		row[colConfigIndex] = ""
		row[colLayersIndex] = ""
	}

	table.Append(row) //nolint:errcheck

	for i := range img.Manifests {
		err := addManifestToTable(table, "", "", &img.Manifests[i], verbose)
		if err != nil {
			return err
		}
	}

	return nil
}

func addManifestToTable(table *tablewriter.Table, imageName, tagName string, manifest *common.ManifestSummary,
	verbose bool,
) error {
	manifestDigest, err := godigest.Parse(manifest.Digest)
	if err != nil {
		return fmt.Errorf("error parsing manifest digest %s: %w", manifest.Digest, err)
	}

	configDigest, err := godigest.Parse(manifest.ConfigDigest)
	if err != nil {
		return fmt.Errorf("error parsing config digest %s: %w", manifest.ConfigDigest, err)
	}

	platform := getPlatformStr(manifest.Platform)
	manifestDigestStr := ellipsize(manifestDigest.Encoded(), digestWidth, "")
	configDigestStr := ellipsize(configDigest.Encoded(), configWidth, "")
	imgSize, _ := strconv.ParseUint(manifest.Size, 10, 64)
	size := ellipsize(strings.ReplaceAll(humanize.Bytes(imgSize), " ", ""), sizeWidth, ellipsis)
	isSigned := manifest.IsSigned
	row := make([]string, 8) //nolint:mnd

	row[colImageNameIndex] = imageName
	row[colTagIndex] = tagName
	row[colDigestIndex] = manifestDigestStr
	row[colPlatformIndex] = platform
	row[colSizeIndex] = size
	row[colIsSignedIndex] = strconv.FormatBool(isSigned)

	if verbose {
		row[colConfigIndex] = configDigestStr
		row[colLayersIndex] = ""
	}

	table.Append(row) //nolint:errcheck

	if verbose {
		for _, entry := range manifest.Layers {
			layerSize, _ := strconv.ParseUint(entry.Size, 10, 64)
			size := ellipsize(strings.ReplaceAll(humanize.Bytes(layerSize), " ", ""), sizeWidth, ellipsis)

			layerDigest, err := godigest.Parse(entry.Digest)
			if err != nil {
				return fmt.Errorf("error parsing layer digest %s: %w", entry.Digest, err)
			}

			layerDigestStr := ellipsize(layerDigest.Encoded(), digestWidth, "")

			layerRow := make([]string, 8) //nolint:mnd
			layerRow[colImageNameIndex] = ""
			layerRow[colTagIndex] = ""
			layerRow[colDigestIndex] = ""
			layerRow[colPlatformIndex] = ""
			layerRow[colSizeIndex] = size
			layerRow[colConfigIndex] = ""
			layerRow[colLayersIndex] = layerDigestStr

			table.Append(layerRow) //nolint:errcheck
		}
	}

	return nil
}

func getPlatformStr(platform common.Platform) string {
	if platform.Arch == "" && platform.Os == "" {
		return ""
	}

	fullPlatform := platform.Os

	if platform.Arch != "" {
		fullPlatform = fullPlatform + "/" + platform.Arch
		fullPlatform = strings.Trim(fullPlatform, "/")

		if platform.Variant != "" {
			fullPlatform = fullPlatform + "/" + platform.Variant
		}
	}

	return fullPlatform
}

func (img imageStruct) stringJSON() (string, error) {
	// Output is in json lines format - do not indent, append new line after json
	json := jsoniter.ConfigCompatibleWithStandardLibrary

	body, err := json.Marshal(img)
	if err != nil {
		return "", err
	}

	return string(body) + "\n", nil
}

func (img imageStruct) stringYAML() (string, error) {
	// Output will be a multidoc yaml - use triple-dash to indicate a new document
	body, err := yaml.Marshal(&img)
	if err != nil {
		return "", err
	}

	return "---\n" + string(body), nil
}

type catalogResponse struct {
	Repositories []string `json:"repositories"`
}

func combineServerAndEndpointURL(serverURL, endPoint string) (string, error) {
	if err := validateURL(serverURL); err != nil {
		return "", err
	}

	newURL, err := url.Parse(serverURL)
	if err != nil {
		return "", zerr.ErrInvalidURL
	}

	newURL, _ = newURL.Parse(endPoint)

	return newURL.String(), nil
}

func ellipsize(text string, maxLength int, trailing string) string {
	text = strings.TrimSpace(text)
	if len(text) <= maxLength {
		return text
	}

	chopLength := len(trailing)

	return text[:maxLength-chopLength] + trailing
}

func getCVETableWriter(writer io.Writer) *tablewriter.Table {
	table := getCommonTableWriter(writer)
	table.Options(
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().
			Set(colCVEIDIndex, cveIDWidth).
			Set(colCVESeverityIndex, cveSeverityWidth).
			Set(colCVETitleIndex, cveTitleWidth).
			Set(colCVEVulnPkgNameIndex, cveVulnPkgNameWidth).
			Set(colCVEVulnPkgPathIndex, cveVulnPkgPathWidth).
			Set(colCVEVulnPkgInstalledVerIndex, cveVulnPkgInstalledVerWidth).
			Set(colCVEVulnPkgFixedVerIndex, cveVulnPkgFixedVerWidth)),
	)

	return table
}

func (service *searchService) getRepos(ctx context.Context, config SearchConfig, username, password string,
	rch chan stringResult, wtgrp *sync.WaitGroup,
) {
	defer wtgrp.Done()
	defer close(rch)

	catalog := &catalogResponse{}

	catalogEndPoint, err := combineServerAndEndpointURL(config.ServURL, fmt.Sprintf("%s%s",
		constants.RoutePrefix, constants.ExtCatalogPrefix))
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	_, err = service.httpClient.makeGETRequest(ctx, catalogEndPoint, username, password, config.VerifyTLS,
		config.Debug, catalog, config.ResultWriter)
	if err != nil {
		if common.IsContextDone(ctx) {
			return
		}
		rch <- stringResult{"", err}

		return
	}

	fmt.Fprintln(config.ResultWriter, "\nREPOSITORY NAME")

	if config.SortBy == SortByAlphabeticAsc {
		for _, repo := range catalog.Repositories {
			fmt.Fprintln(config.ResultWriter, repo)
		}
	} else {
		// Iterate in reverse order
		repos := catalog.Repositories
		for i := range slices.Backward(repos) {
			fmt.Fprintln(config.ResultWriter, repos[i])
		}
	}
}

const (
	imageNameWidth   = 10
	tagWidth         = 8
	digestWidth      = 8
	platformWidth    = 16
	sizeWidth        = 10
	isSignedWidth    = 6
	downloadsWidth   = 10
	signedWidth      = 10
	lastUpdatedWidth = 14
	configWidth      = 8
	layersWidth      = 8
	ellipsis         = "..."

	cveIDWidth                  = 16
	cveSeverityWidth            = 8
	cveTitleWidth               = 48
	cveVulnPkgNameWidth         = 35
	cveVulnPkgPathWidth         = 30
	cveVulnPkgInstalledVerWidth = 20
	cveVulnPkgFixedVerWidth     = 20

	colCVEIDIndex                  = 0
	colCVESeverityIndex            = 1
	colCVETitleIndex               = 2
	colCVEVulnPkgNameIndex         = 3
	colCVEVulnPkgPathIndex         = 4
	colCVEVulnPkgInstalledVerIndex = 5
	colCVEVulnPkgFixedVerIndex     = 6

	cveColTotalCount = 7

	defaultOutputFormat = "text"
)

const (
	colImageNameIndex = iota
	colTagIndex
	colPlatformIndex
	colDigestIndex
	colConfigIndex
	colIsSignedIndex
	colLayersIndex
	colSizeIndex

	rowWidth
)

const (
	repoNameIndex = iota
	repoSizeIndex
	repoLastUpdatedIndex
	repoDownloadsIndex
	repoStarsIndex
	repoPlatformsIndex

	repoRowWidth
)

const (
	refArtifactTypeIndex = iota
	refSizeIndex
	refDigestIndex

	refRowWidth
)
