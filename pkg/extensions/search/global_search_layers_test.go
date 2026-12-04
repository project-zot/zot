//go:build search

package search_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"gopkg.in/resty.v1"

	"zotregistry.dev/zot/v2/pkg/api"
	"zotregistry.dev/zot/v2/pkg/api/config"
	zcommon "zotregistry.dev/zot/v2/pkg/common"
	extconf "zotregistry.dev/zot/v2/pkg/extensions/config"
	"zotregistry.dev/zot/v2/pkg/log"
	testcommon "zotregistry.dev/zot/v2/pkg/test/common"
	testimage "zotregistry.dev/zot/v2/pkg/test/image-utils"
	ociutils "zotregistry.dev/zot/v2/pkg/test/oci-utils"
)

func TestGlobalSearchLayers(t *testing.T) {
	conf := config.New()
	conf.HTTP.Port = "0"
	conf.Storage.RootDirectory = t.TempDir()
	conf.HTTP.AccessControl = &config.AccessControlConfig{
		Repositories: config.Repositories{"public-*": {AnonymousPolicy: []string{"read"}}},
	}
	enabled := true
	conf.Extensions = &extconf.ExtensionConfig{Search: &extconf.SearchConfig{Enable: &enabled}}
	store := ociutils.GetDefaultStoreController(conf.Storage.RootDirectory, log.NewTestLogger())

	sharedBlob := []byte("shared layer")
	amd := testimage.CreateImageWith().LayerBlobs([][]byte{sharedBlob, []byte("amd64 layer")}).
		PlatformConfig("amd64", "linux").Build()
	child := testimage.CreateImageWith().LayerBlobs([][]byte{sharedBlob}).PlatformConfig("amd64", "linux").Build()
	arm := testimage.CreateImageWith().LayerBlobs([][]byte{[]byte("arm64 layer")}).PlatformConfig("arm64", "linux").Build()
	secret := testimage.CreateImageWith().LayerBlobs([][]byte{[]byte("private layer")}).DefaultConfig().Build()
	multi := testimage.CreateMultiarchWith().Images([]testimage.Image{child, arm}).Build()

	for _, entry := range []struct {
		repo, tag string
		image     testimage.Image
	}{
		{"public-a", "tag", amd}, {"public-a", "alias", amd}, {"public-b", "tag", amd}, {"private", "tag", secret},
	} {
		if err := testimage.WriteImageToFileSystem(entry.image, entry.repo, entry.tag, store); err != nil {
			t.Fatal(err)
		}
	}

	if err := testimage.WriteMultiArchImageToFileSystem(multi, "public-multi", "tag", store); err != nil {
		t.Fatal(err)
	}

	manager := testcommon.NewControllerManager(api.NewController(conf))
	baseURL := manager.StartAndWait()
	t.Cleanup(manager.StopServer)

	shared := zcommon.LayerSummary{
		Digest: amd.Manifest.Layers[0].Digest.String(), Size: strconv.Itoa(len(sharedBlob)),
	}
	amdOnly := zcommon.LayerSummary{
		Digest: amd.Manifest.Layers[1].Digest.String(), Size: strconv.FormatInt(amd.Manifest.Layers[1].Size, 10),
	}
	armOnly := zcommon.LayerSummary{
		Digest: arm.Manifest.Layers[0].Digest.String(), Size: strconv.FormatInt(arm.Manifest.Layers[0].Size, 10),
	}

	for _, testCase := range []struct {
		name, query, options string
		layers               []zcommon.LayerSummary
		total, count         int
	}{
		{
			name: "shared layer across tags and repos", query: shared.Digest, layers: []zcommon.LayerSummary{shared},
			total: 4, count: 4,
		},
		{
			name: "layer prefix in one child manifest", query: armOnly.Digest[:20], layers: []zcommon.LayerSummary{armOnly},
			total: 1, count: 1,
		},
		{
			name: "short digest", query: "sha256:", options: ", requestedPage:{sortBy:ALPHABETIC_ASC}",
			layers: []zcommon.LayerSummary{shared, amdOnly, armOnly}, total: 4, count: 4,
		},
		{
			name: "only layers on the image page", query: "sha256:",
			options: ", requestedPage:{limit:1,offset:3,sortBy:ALPHABETIC_ASC}",
			layers:  []zcommon.LayerSummary{shared, armOnly}, total: 4, count: 1,
		},
		{
			name: "platform filter", query: "sha256:", options: `, filter:{Arch:["arm64"]}`,
			layers: []zcommon.LayerSummary{shared, armOnly}, total: 1, count: 1,
		},
		{name: "index digest", query: multi.DigestStr(), total: 1, count: 1},
		{name: "manifest digest", query: arm.DigestStr(), total: 1, count: 1},
		{name: "config digest", query: arm.ConfigDescriptor.Digest.String(), total: 1, count: 1},
		{name: "no digest match", query: "sha256:" + fmt.Sprintf("%064x", 0)},
		{name: "unreadable repo", query: secret.Manifest.Layers[0].Digest.String()},
		{name: "repo search", query: "public-a", total: 1, count: 1},
		{name: "image search", query: "public-a:tag", total: 1, count: 1},
		{name: "tag search", query: ":tag", total: 3, count: 3},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			query := fmt.Sprintf(`{GlobalSearch(query:%q%s){Layers{Digest Size} Page{TotalCount ItemCount}}}`,
				testCase.query, testCase.options)
			resp, err := resty.R().Get(baseURL + graphqlQueryPrefix + "?query=" + url.QueryEscape(query))
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("unexpected HTTP %d: %s", resp.StatusCode(), resp.Body())
			}

			var result zcommon.GlobalSearchResultResp
			if err := json.Unmarshal(resp.Body(), &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Errors) > 0 {
				t.Fatalf("GraphQL errors: %v", result.Errors)
			}
			if layers := result.GlobalSearch.Layers; !slices.Equal(layers, testCase.layers) {
				t.Errorf("layers = %v, want %v", layers, testCase.layers)
			}
			if page := result.GlobalSearch.Page; page.TotalCount != testCase.total || page.ItemCount != testCase.count {
				t.Errorf("page = %v, want total %d and count %d", page, testCase.total, testCase.count)
			}
		})
	}
}
