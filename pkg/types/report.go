package types

import (
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1" // nolint: goimports

	"github.com/aquasecurity/trivy/pkg/fanal/image/name"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
)

// TrivyInfo contains Trivy-specific information
type TrivyInfo struct {
	Version string      `json:",omitempty"` // Client version
	Server  VersionInfo `json:",omitzero"`  // Server info (client/server mode only)
}

// Report represents a scan result
type Report struct {
	SchemaVersion int       `json:",omitempty"`
	Trivy         TrivyInfo `json:",omitzero"`
	ReportID      string    `json:",omitempty"` // Unique identifier for this scan report
	CreatedAt     time.Time `json:",omitzero"`

	// ArtifactID uniquely identifies the scanned artifact.
	// For container images: hash(ImageID + Registry + Repository) - ensures same image in different repos have different IDs
	// For repositories: hash(RepoURL + Commit) or hash(Path + Commit) for local repos
	// For filesystems: empty string
	// For other artifact types: empty string
	ArtifactID string `json:",omitempty"`

	ArtifactName string              `json:",omitempty"`
	ArtifactType ftypes.ArtifactType `json:",omitempty"`
	Metadata     Metadata            `json:",omitzero"`
	Results      Results             `json:",omitempty"`

	// parsed SBOM
	BOM *core.BOM `json:"-"` // Just for internal usage, not exported in JSON
}

// Metadata represents a metadata of artifact
type Metadata struct {
	Size int64      `json:",omitempty"`
	OS   *ftypes.OS `json:",omitempty"`

	// Container image
	ImageID     string         `json:",omitempty"`
	DiffIDs     []string       `json:",omitempty"`
	RepoTags    []string       `json:",omitempty"`
	RepoDigests []string       `json:",omitempty"`
	Reference   name.Reference `json:",omitzero"`
	ImageConfig v1.ConfigFile  `json:",omitzero"`
	Layers      ftypes.Layers  `json:",omitzero"`

	// Git repository
	RepoURL   string   `json:",omitzero"`
	Branch    string   `json:",omitzero"`
	Tags      []string `json:",omitzero"`
	Commit    string   `json:",omitzero"`
	CommitMsg string   `json:",omitzero"`
	Author    string   `json:",omitzero"`
	Committer string   `json:",omitzero"`
}

// Results to hold list of Result
type Results []Result

type ResultClass string
type Compliance = string
type Format string
type ColorMode string

const (
	ClassUnknown     ResultClass = "unknown"
	ClassOSPkg       ResultClass = "os-pkgs"      // For detected packages and vulnerabilities in OS packages
	ClassLangPkg     ResultClass = "lang-pkgs"    // For detected packages and vulnerabilities in language-specific packages
	ClassConfig      ResultClass = "config"       // For detected misconfigurations
	ClassSecret      ResultClass = "secret"       // For detected secrets
	ClassLicense     ResultClass = "license"      // For detected package licenses
	ClassLicenseFile ResultClass = "license-file" // For detected licenses in files
	ClassCrypto      ResultClass = "crypto"       // For inventoried cryptographic assets
	ClassCustom      ResultClass = "custom"

	ComplianceK8sNsa10           = Compliance("k8s-nsa-1.0")
	ComplianceK8sCIS123          = Compliance("k8s-cis-1.23")
	ComplianceK8sPSSBaseline01   = Compliance("k8s-pss-baseline-0.1")
	ComplianceK8sPSSRestricted01 = Compliance("k8s-pss-restricted-0.1")
	ComplianceAWSCIS12           = Compliance("aws-cis-1.2")
	ComplianceAWSCIS14           = Compliance("aws-cis-1.4")
	ComplianceDockerCIS160       = Compliance("docker-cis-1.6.0")
	ComplianceEksCIS14           = Compliance("eks-cis-1.4")
	ComplianceRke2CIS124         = Compliance("rke2-cis-1.24")

	FormatTable      Format = "table"
	FormatJSON       Format = "json"
	FormatTemplate   Format = "template"
	FormatSarif      Format = "sarif"
	FormatCycloneDX  Format = "cyclonedx"
	FormatSPDX       Format = "spdx"
	FormatSPDXJSON   Format = "spdx-json"
	FormatSPDX3JSON  Format = "spdx3-json"
	FormatGitHub     Format = "github"
	FormatCosignVuln Format = "cosign-vuln"

	ColorAuto   ColorMode = "auto"   // Colorize output only when writing to a terminal
	ColorAlways ColorMode = "always" // Always colorize output
	ColorNever  ColorMode = "never"  // Never colorize output
)

var BuiltInK8sCompliances = []string{
	ComplianceK8sNsa10,
	ComplianceK8sCIS123,
	ComplianceEksCIS14,
	ComplianceRke2CIS124,
	ComplianceK8sPSSBaseline01,
	ComplianceK8sPSSRestricted01,
}

var (
	SupportedFormats = []Format{
		FormatTable,
		FormatJSON,
		FormatTemplate,
		FormatSarif,
		FormatCycloneDX,
		FormatSPDX,
		FormatSPDXJSON,
		FormatSPDX3JSON,
		FormatGitHub,
		FormatCosignVuln,
	}
	SupportedSBOMFormats = []Format{
		FormatCycloneDX,
		FormatSPDX,
		FormatSPDXJSON,
		FormatSPDX3JSON,
		FormatGitHub,
	}
	// SPDXFormats are the formats of all SPDX versions.
	SPDXFormats = []Format{
		FormatSPDX,
		FormatSPDXJSON,
		FormatSPDX3JSON,
	}
	CryptoFindingsFormats = []Format{
		FormatJSON,
		FormatTable,
	}
	SupportedColorModes = []ColorMode{
		ColorAuto,
		ColorAlways,
		ColorNever,
	}
	SupportedCompliances = []string{
		ComplianceK8sNsa10,
		ComplianceK8sCIS123,
		ComplianceK8sPSSBaseline01,
		ComplianceK8sPSSRestricted01,
		ComplianceAWSCIS12,
		ComplianceAWSCIS14,
		ComplianceDockerCIS160,
		ComplianceEksCIS14,
		ComplianceRke2CIS124,
	}
)

type TableMode string

const (
	Summary  TableMode = "summary"
	Detailed TableMode = "detailed"
)

var SupportedTableModes = []TableMode{
	Summary,
	Detailed,
}

// Result holds a target and detected vulnerabilities
type Result struct {
	Target            string                     `json:"Target"`
	Class             ResultClass                `json:"Class,omitempty"`
	Type              ftypes.TargetType          `json:"Type,omitempty"`
	Packages          []ftypes.Package           `json:"Packages,omitempty"`
	Vulnerabilities   []DetectedVulnerability    `json:"Vulnerabilities,omitempty"`
	MisconfSummary    *MisconfSummary            `json:"MisconfSummary,omitempty"`
	Misconfigurations []DetectedMisconfiguration `json:"Misconfigurations,omitempty"`
	Secrets           []DetectedSecret           `json:"Secrets,omitempty"`
	Licenses          []DetectedLicense          `json:"Licenses,omitempty"`
	CryptoAssets      []ftypes.CryptoAsset       `json:"CryptoAssets,omitempty"`
	CryptoFindings    []CryptoFinding            `json:"CryptoFindings,omitempty"`
	CustomResources   []ftypes.CustomResource    `json:"CustomResources,omitempty"`

	// ModifiedFindings holds a list of findings that have been modified from their original state.
	// This can include vulnerabilities that have been marked as ignored, not affected, or have had
	// their severity adjusted. It's still in an experimental stage and may change in the future.
	ModifiedFindings []ModifiedFinding `json:"ExperimentalModifiedFindings,omitempty"`
}

func (r *Result) IsEmpty() bool {
	return len(r.Packages) == 0 && len(r.Vulnerabilities) == 0 && len(r.Misconfigurations) == 0 &&
		len(r.Secrets) == 0 && len(r.Licenses) == 0 && len(r.CryptoAssets) == 0 &&
		len(r.CryptoFindings) == 0 && len(r.CustomResources) == 0 && len(r.ModifiedFindings) == 0
}

type MisconfSummary struct {
	Successes int
	Failures  int
}

func (s MisconfSummary) Empty() bool {
	return s.Successes == 0 && s.Failures == 0
}

// Failed returns whether the result includes any vulnerabilities, misconfigurations or secrets
func (results Results) Failed() bool {
	for _, r := range results {
		if len(r.Vulnerabilities) > 0 {
			return true
		}
		for _, m := range r.Misconfigurations {
			if m.Status == MisconfStatusFailure {
				return true
			}
		}
		if len(r.Secrets) > 0 {
			return true
		}
		if len(r.Licenses) > 0 {
			return true
		}
		if len(r.CryptoFindings) > 0 {
			return true
		}
	}
	return false
}

// DropCryptoFindings removes the findings of the built-in crypto checks and keeps the
// cryptographic assets.
func (results Results) DropCryptoFindings() {
	for i := range results {
		results[i].CryptoFindings = nil
	}
}
