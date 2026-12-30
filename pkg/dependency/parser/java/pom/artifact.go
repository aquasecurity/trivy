package pom

import (
	"cmp"
	"strings"
	"sync"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/version/doc"
	xslices "github.com/aquasecurity/trivy/pkg/x/slices"
)

var (
	emptyVersionWarn = sync.OnceFunc(func() {
		log.WithPrefix("pom").Warn("Dependency version cannot be determined. Child dependencies will not be found.",
			// e.g. https://trivy.dev/docs/latest/coverage/language/java/#empty-dependency-version
			log.String("details", doc.URL("guide/coverage/language/java/", "empty-dependency-version")))
	})
)

type artifactCoordinates struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
}

func (c artifactCoordinates) Name() string {
	return c.GroupID + ":" + c.ArtifactID
}

// Key identifies a dependency for merging and version selection. Unclassified
// jars use the existing groupId:artifactId spelling in package IDs.
func (c artifactCoordinates) Key() string {
	name := c.Name()
	typ := cmp.Or(c.Type, "jar")
	if c.Classifier != "" {
		return name + ":" + typ + ":" + c.Classifier
	}
	if typ != "jar" {
		return name + ":" + typ
	}
	return name
}

type artifact struct {
	artifactCoordinates
	Version  version
	Licenses []string

	Exclusions set.Set[string]

	Module       bool
	Relationship ftypes.Relationship

	Locations ftypes.Locations

	// For correctly calculation package ID (hash),
	// We need to store the file paths for root or module artifacts.
	// For other artifacts, it will be empty.
	RootFilePath string

	// Repositories got from current POM, upper-level POMs and parent POMs.
	Repositories []repository
}

func newArtifact(groupID, artifactID, version string, licenses []string, props map[string]string) artifact {
	return artifact{
		artifactCoordinates: artifactCoordinates{
			GroupID:    evaluateVariable(groupID, props, nil),
			ArtifactID: evaluateVariable(artifactID, props, nil),
		},
		Version:      newVersion(evaluateVariable(version, props, nil)),
		Licenses:     licenses,
		Relationship: ftypes.RelationshipIndirect, // default
	}
}

func (a artifact) IsEmpty() bool {
	if a.GroupID == "" || a.ArtifactID == "" {
		return true
	}
	if a.Version.String() == "" {
		emptyVersionWarn()
		log.WithPrefix("pom").Debug("Dependency version cannot be determined.",
			log.String("GroupID", a.GroupID),
			log.String("ArtifactID", a.ArtifactID),
		)
	}
	return false
}

func (a artifact) Equal(o artifact) bool {
	return a.GroupID == o.GroupID || a.ArtifactID == o.ArtifactID || a.Version.String() == o.Version.String()
}

func (a artifact) ToPOMLicenses() pomLicenses {
	return pomLicenses{
		License: xslices.Map(a.Licenses, func(lic string) pomLicense {
			return pomLicense{Name: lic}
		}),
	}
}

func (a artifact) Inherit(parent artifact) artifact {
	// inherited from a parent
	if a.GroupID == "" {
		a.GroupID = parent.GroupID
	}

	if len(a.Licenses) == 0 {
		a.Licenses = parent.Licenses
	}

	if a.Version.String() == "" {
		a.Version = parent.Version
	}
	return a
}

func (a artifact) String() string {
	return a.Key() + ":" + a.Version.String()
}

type version struct {
	ver  string
	hard bool
}

// Only soft and hard requirements for the specified version are supported at the moment.
func newVersion(s string) version {
	var hard bool
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.Trim(s, "[]")
		hard = true
	}

	// TODO: Other requirements are not supported
	if strings.ContainsAny(s, ",()[]") {
		s = ""
	}

	return version{
		ver:  s,
		hard: hard,
	}
}

func (v1 version) shouldOverride(v2 version) bool {
	if !v1.hard && v2.hard {
		return true
	}
	return false
}

func (v1 version) String() string {
	return v1.ver
}
