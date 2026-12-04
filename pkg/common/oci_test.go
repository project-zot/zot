package common_test

import (
	"strings"
	"testing"
	"time"

	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	. "github.com/smartystreets/goconvey/convey"

	"zotregistry.dev/zot/v2/pkg/common"
)

func TestOCI(t *testing.T) {
	Convey("Test image dir and digest", t, func() {
		repo, digest := common.GetImageDirAndDigest("image")
		So(repo, ShouldResemble, "image")
		So(digest, ShouldResemble, "")
	})

	Convey("LooksLikeDigestReference", t, func() {
		So(common.LooksLikeDigestReference("sha256:baddigeststring"), ShouldBeTrue)
		So(common.LooksLikeDigestReference("sha256:"+strings.Repeat("a", 64)), ShouldBeFalse)
		So(common.LooksLikeDigestReference("1.0"), ShouldBeFalse)
		So(common.LooksLikeDigestReference("latest"), ShouldBeFalse)
	})

	Convey("GetManifestLastUpdated", t, func() {
		configCreated := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		annotationCreated := time.Date(2026, 6, 1, 12, 30, 0, 0, time.UTC)
		manifest := ispec.Manifest{
			Annotations: map[string]string{ispec.AnnotationCreated: annotationCreated.Format(time.RFC3339)},
		}

		Convey("uses the time of the image config when it has one", func() {
			lastUpdated := common.GetManifestLastUpdated(manifest, ispec.Image{Created: &configCreated})
			So(lastUpdated, ShouldEqual, configCreated)

			lastUpdated = common.GetManifestLastUpdated(manifest,
				ispec.Image{History: []ispec.History{{Created: &configCreated}}})
			So(lastUpdated, ShouldEqual, configCreated)
		})

		Convey("falls back to the created annotation when the config has no time", func() {
			// e.g. a Helm chart: its config is not an image config and is not parsed.
			lastUpdated := common.GetManifestLastUpdated(manifest, ispec.Image{})
			So(lastUpdated.Equal(annotationCreated), ShouldBeTrue)
		})

		Convey("returns the zero time without a valid created annotation", func() {
			So(common.GetManifestLastUpdated(ispec.Manifest{}, ispec.Image{}).IsZero(), ShouldBeTrue)

			manifest.Annotations[ispec.AnnotationCreated] = "not a time"
			So(common.GetManifestLastUpdated(manifest, ispec.Image{}).IsZero(), ShouldBeTrue)
		})
	})
}
