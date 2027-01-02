// Package spdx contains code shared by the SPDX marshalers and unmarshalers of different SPDX versions.
package spdx

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mitchellh/hashstructure/v2"
	"github.com/package-url/packageurl-go"
	"github.com/samber/lo"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/licensing"
	"github.com/aquasecurity/trivy/pkg/licensing/expression"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/uuid"
	xslices "github.com/aquasecurity/trivy/pkg/x/slices"
)

const (
	DocumentNamespace = "http://trivy.dev"
	NoneField         = "NONE"
	NoAssertionField  = "NOASSERTION"
	NoRoot            = "unknown"

	ElementOperatingSystem = "OperatingSystem"
	ElementApplication     = "Application"
	ElementPackage         = "Package"
	ElementFile            = "File"

	LicenseRefPrefix = "LicenseRef"

	// CreatorOrganization and CreatorTool are the creators of the SBOMs that Trivy generates.
	CreatorOrganization = "aquasecurity"
	CreatorTool         = "trivy"

	// LicenseTextComment is the comment of a license whose text is found in package metadata.
	LicenseTextComment = "The license text represents text found in package metadata and may not represent the full text of the license"
)

var (
	SourcePackagePrefix = "built package from"
	SourceFilePrefix    = "package found in"
)

// duplicateProperties contains a list of properties contained in other fields.
var duplicateProperties = []string{
	// `SourceInfo` contains SrcName and SrcVersion (it contains PropertySrcRelease and PropertySrcEpoch)
	core.PropertySrcName,
	core.PropertySrcRelease,
	core.PropertySrcEpoch,
	core.PropertySrcVersion,
	// `File` contains filePath.
	core.PropertyFilePath,
}

type Hash func(v any, format hashstructure.Format, opts *hashstructure.HashOptions) (uint64, error)

func CalcID(h Hash, v any) (string, error) {
	f, err := h(v, hashstructure.FormatV2, &hashstructure.HashOptions{
		ZeroNil:      true,
		SlicesAsSets: true,
	})
	if err != nil {
		return "", xerrors.Errorf("could not build component ID for %+v: %w", v, err)
	}

	return strconv.FormatUint(f, 16), nil
}

func elementID(elementType, pkgID string) string {
	return fmt.Sprintf("%s-%s", elementType, pkgID)
}

// RootID returns the ID of the root component.
func RootID(h Hash, root *core.Component) (string, error) {
	pkgID, err := CalcID(h, fmt.Sprintf("%s-%s", root.Name, root.Type))
	if err != nil {
		return "", err
	}
	return elementID(camelCase(string(root.Type)), pkgID), nil
}

// PackageID returns the ID of the component.
func PackageID(h Hash, c *core.Component) (string, error) {
	pkgID, err := CalcID(h, withoutSourcedDigests(c))
	if err != nil {
		return "", err
	}

	var elementType string
	switch c.Type {
	case core.TypeOS:
		elementType = ElementOperatingSystem
	case core.TypeApplication:
		elementType = ElementApplication
	case core.TypeLibrary:
		elementType = ElementPackage
	default:
		// Other types use the type as the prefix, as the root does, e.g. "Platform-<hash>".
		elementType = camelCase(string(c.Type))
	}
	return elementID(elementType, pkgID), nil
}

// FileID returns the ID of the file.
func FileID(h Hash, filePath string) (string, error) {
	pkgID, err := CalcID(h, filePath)
	if err != nil {
		return "", err
	}
	return elementID(ElementFile, pkgID), nil
}

// RootDocumentNamespace returns the document namespace that ends with a random UUID.
func RootDocumentNamespace(root *core.Component) string {
	return RootDocumentNamespaceWithID(root, uuid.New().String())
}

// RootDocumentNamespaceWithID returns the document namespace that ends with the given ID.
func RootDocumentNamespaceWithID(root *core.Component, id string) string {
	if root == nil {
		return fmt.Sprintf("%s/%s/%s", DocumentNamespace, NoRoot, id)
	}
	return fmt.Sprintf("%s/%s/%s-%s",
		DocumentNamespace,
		string(root.Type),
		strings.ReplaceAll(strings.ReplaceAll(root.Name, "https://", ""), "http://", ""), // remove http(s):// prefix when scanning repos
		id,
	)
}

// IsNoLicense returns true if the license field has no license information.
func IsNoLicense(license string) bool {
	return license == "" || license == NoneField || license == NoAssertionField
}

func PackageDownloadLocation(root *core.Component) string {
	location := NoneField
	// this field is used for git/mercurial/subversion/bazaar:
	// https://spdx.github.io/spdx-spec/v2.2.2/package-information/#77-package-download-location-field
	if root.Type == core.TypeRepository {
		// Trivy currently only supports git repositories. Format examples:
		// git+https://git.myproject.org/MyProject.git
		// git+http://git.myproject.org/MyProject
		location = fmt.Sprintf("git+%s", root.Name)
	}
	return location
}

func PackageName(component *core.Component) string {
	if p := component.PkgIdentifier.PURL; p != nil && component.Group != "" {
		if p.Type == packageurl.TypeMaven || p.Type == packageurl.TypeGradle {
			return component.Group + ":" + component.Name
		}
		return component.Group + "/" + component.Name
	}
	return component.Name
}

// ToolName returns the name of the Trivy tool with the version, e.g. "trivy-0.56.2".
func ToolName(version string) string {
	return fmt.Sprintf("%s-%s", CreatorTool, version)
}

// LicenseNameText returns the text of a license that is known only by its name.
func LicenseNameText(license string) string {
	return fmt.Sprintf("This component is licensed under %q", license)
}

// SourceInfo returns the source info of the package.
func SourceInfo(c *core.Component) string {
	if c.SrcName != "" {
		return fmt.Sprintf("%s: %s %s", SourcePackagePrefix, c.SrcName, c.SrcVersion)
	} else if c.SrcFile != "" {
		return fmt.Sprintf("%s: %s", SourceFilePrefix, c.SrcFile)
	}
	return ""
}

// ParseSourceInfo returns the name and the version of the source package from the source info written by SourceInfo.
// It returns empty strings if the source info is not about a source package.
func ParseSourceInfo(sourceInfo string) (name, version string) {
	if !strings.HasPrefix(sourceInfo, SourcePackagePrefix) {
		return "", ""
	}
	srcPkg := strings.TrimPrefix(sourceInfo, SourcePackagePrefix+": ")
	name, version, _ = strings.Cut(srcPkg, " ")
	return name, version
}

// ComponentProperties returns the properties of the component that are not in other fields.
func ComponentProperties(c *core.Component) []core.Property {
	return lo.Filter(c.Properties, func(p core.Property, _ int) bool {
		return !slices.Contains(duplicateProperties, p.Name) && p.Value != ""
	})
}

// PropertyStatements returns the properties that are not in other fields as "Key: Value" statements.
func PropertyStatements(c *core.Component) []string {
	return lo.Map(ComponentProperties(c), func(p core.Property, _ int) string {
		return fmt.Sprintf("%s: %s", p.Name, p.Value)
	})
}

// OtherLicense is a license that is not included in the SPDX license list.
type OtherLicense struct {
	ID      string // LicenseRef-<hash>, the ID of the license in the license expression
	Name    string // The name of the license; empty if the license is a text
	Text    string
	Comment string
}

// NormalizeLicenses joins the licenses into one SPDX license expression.
// The licenses that are not included in the SPDX license list are replaced with their IDs
// and returned as other licenses sorted by ID.
func NormalizeLicenses(h Hash, licenses []string) (string, []OtherLicense, error) {
	otherLicenses := make(map[string]OtherLicense) // ID -> license
	addOtherLicense := func(license string, text bool) string {
		otherLicense := newOtherLicense(h, license, text)
		otherLicenses[otherLicense.ID] = otherLicense
		return otherLicense.ID
	}

	expr := joinLicenses(licenses, addOtherLicense)
	normalized, err := normalizeLicenseExpression(expr, addOtherLicense)
	if err != nil {
		return "", nil, xerrors.Errorf("unable to normalize %q: %w", expr, err)
	}

	others := lo.Values(otherLicenses)
	slices.SortFunc(others, func(a, b OtherLicense) int {
		return strings.Compare(a.ID, b.ID)
	})
	return normalized, others, nil
}

// newOtherLicense creates the license that is not included in the SPDX license list.
func newOtherLicense(h Hash, license string, text bool) OtherLicense {
	// The ID is the hash of the SPDX 2.3 license, so the IDs are the same in all SPDX versions.
	otherLicense := v2_3.OtherLicense{}
	if text {
		otherLicense.LicenseName = NoAssertionField
		otherLicense.ExtractedText = license
		otherLicense.LicenseComment = LicenseTextComment
	} else {
		otherLicense.LicenseName = license
		otherLicense.ExtractedText = LicenseNameText(license)
	}
	licenseID, err := CalcID(h, otherLicense)
	if err != nil {
		// This must be an unattainable case.
		log.WithPrefix(log.PrefixSPDX).Warn("Unable to calculate SPDX licenses ID",
			log.String("license", license), log.Err(err))
		licenseID = license
	}

	return OtherLicense{
		ID:      LicenseRefPrefix + "-" + licenseID,
		Name:    lo.Ternary(text, "", license),
		Text:    otherLicense.ExtractedText,
		Comment: otherLicense.LicenseComment,
	}
}

// joinLicenses joins licenses into one expression.
// newOtherLicense is called for each license text and returns the ID to use in the expression instead.
func joinLicenses(licenses []string, newOtherLicense func(license string, text bool) string) string {
	return strings.Join(xslices.Map(licenses, func(license string) string {
		// We need to save text licenses before normalization,
		// because it is impossible to handle all cases possible in the text.
		// as an example, parse a license with 2 consecutive tokens (see https://github.com/aquasecurity/trivy/issues/8465)
		if after, ok := strings.CutPrefix(license, licensing.LicenseTextPrefix); ok {
			return newOtherLicense(after, true)
		}

		// e.g. GPL-3.0-with-autoconf-exception
		license = strings.ReplaceAll(license, "-with-", " WITH ")
		license = strings.ReplaceAll(license, "-WITH-", " WITH ")
		return fmt.Sprintf("(%s)", license)
	}), " AND ")
}

// normalizeLicenseExpression normalizes the license expression for SPDX.
// newOtherLicense is called for each license that is not included in the SPDX license list
// and returns the ID to use in the expression instead.
func normalizeLicenseExpression(license string, newOtherLicense func(license string, text bool) string) (string, error) {
	replaceOtherLicenses := func(expr expression.Expression) expression.Expression {
		var licenseName string
		switch e := expr.(type) {
		case expression.SimpleExpr:
			if strings.HasPrefix(e.License, LicenseRefPrefix) || e.IsSPDXExpression() {
				return e
			}

			licenseName = e.License
		case expression.CompoundExpr:
			// Check only CompoundExpr with `WITH` token as one license
			if e.Conjunction() != expression.TokenWith {
				return expr
			}

			// Check that license and exception are valid
			if e.IsSPDXExpression() {
				// Use SimpleExpr for a valid SPDX license with an exception,
				// to avoid parsing the license and exception separately.
				return expression.SimpleExpr{License: e.String()}
			}

			licenseName = e.String()
		}

		return expression.SimpleExpr{License: newOtherLicense(licenseName, false)}
	}

	normalizedLicense, err := expression.Normalize(license, licensing.NormalizeLicenseExpression, expression.NormalizeForSPDX, replaceOtherLicenses)
	if err != nil {
		return "", err
	}
	return normalizedLicense.String(), nil
}

// withoutSourcedDigests returns the component without its core.PropertySourcedDigest properties.
// The source of a digest is not part of the package identity, so it is left out of the SPDX-ID,
// as it is for the digests in Files. An external property with the same name is not a Trivy
// digest source, so it is kept.
func withoutSourcedDigests(c *core.Component) *core.Component {
	cc := *c
	cc.Properties = lo.Reject(c.Properties, func(p core.Property, _ int) bool {
		return !p.External && p.Name == core.PropertySourcedDigest
	})
	return &cc
}

func camelCase(inputUnderScoreStr string) (camelCase string) {
	isToUpper := false
	for k, v := range inputUnderScoreStr {
		if k == 0 {
			camelCase = strings.ToUpper(string(inputUnderScoreStr[0]))
		} else {
			if isToUpper {
				camelCase += strings.ToUpper(string(v))
				isToUpper = false
			} else {
				if v == '_' {
					isToUpper = true
				} else {
					camelCase += string(v)
				}
			}
		}
	}
	return
}
