package v3

import (
	"bytes"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/spdx/v3/v3_0"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/sbom/spdx"
)

type SPDX struct {
	*core.BOM
}

func (s *SPDX) UnmarshalJSON(b []byte) error {
	if s.BOM == nil {
		s.BOM = core.NewBOM(core.Options{})
	}

	// The reader accepts documents of every SPDX 3.0.x version.
	var doc v3_0.Document
	if err := json.ReadInto(bytes.NewReader(b), &doc); err != nil {
		return xerrors.Errorf("failed to load spdx3 json: %w", err)
	}

	if err := s.unmarshal(&doc); err != nil {
		return xerrors.Errorf("failed to unmarshal spdx3: %w", err)
	}
	return nil
}

func (s *SPDX) unmarshal(doc *v3_0.Document) error {
	// Element ID => component / file
	components, files, err := s.parseElements(doc)
	if err != nil {
		return xerrors.Errorf("element parse error: %w", err)
	}

	s.parseAnnotations(doc, components)

	// The properties are sorted when a component is added to the BOM.
	for _, component := range components {
		s.BOM.AddComponent(component)
	}

	s.parseRelationships(doc, components, files)
	return nil
}

// parseElements converts the packages into components and the files into core files.
func (s *SPDX) parseElements(doc *v3_0.Document) (map[string]*core.Component, map[string]core.File, error) {
	rootID := findRootID(doc)

	components := make(map[string]*core.Component)
	files := make(map[string]core.File)
	for _, elem := range doc.Elements {
		switch e := elem.(type) {
		case *v3_0.Package:
			component, err := s.parsePackage(e)
			if err != nil {
				return nil, nil, xerrors.Errorf("failed to parse package: %w", err)
			}
			component.Root = e.ID == rootID
			components[e.ID] = component
		case *v3_0.File:
			files[e.ID] = core.File{
				Path:    e.Name,
				Digests: s.parseHashes(e.VerifiedUsing),
			}
		}
	}
	return components, files, nil
}

// parseAnnotations adds the statements of the annotations as properties of the components.
// Trivy stores properties in annotations.
func (s *SPDX) parseAnnotations(doc *v3_0.Document, components map[string]*core.Component) {
	for _, e := range doc.Elements {
		annotation, ok := e.(*v3_0.Annotation)
		if !ok || annotation.Subject == nil {
			continue
		}
		component, ok := components[annotation.Subject.GetID()]
		if !ok {
			continue
		}
		if k, v, ok := strings.Cut(annotation.Statement, ": "); ok {
			component.Properties = append(component.Properties, core.Property{
				Name:  k,
				Value: v,
			})
		}
	}
}

// parseRelationships adds the licenses and the files to the components and builds the dependency graph.
// Relationships of other types are ignored.
func (s *SPDX) parseRelationships(doc *v3_0.Document, components map[string]*core.Component, files map[string]core.File) {
	for _, e := range doc.Elements {
		rel, ok := e.(v3_0.AnyRelationship)
		if !ok || rel.GetFrom() == nil {
			continue
		}
		parent, ok := components[rel.GetFrom().GetID()]
		if !ok { // Skip if the source is not a package
			continue
		}

		for _, to := range rel.GetTo() {
			switch rel.GetType() {
			// TODO: map the other dependency types (hasStaticLink, hasDynamicLink, hasOptionalDependency,
			// hasProvidedDependency, hasPrerequisite) to RelationshipDependsOn and hasOptionalComponent to RelationshipContains.
			case v3_0.RelationshipType_HasDeclaredLicense:
				if license, ok := to.(*v3_0.LicenseExpression); ok && !isNoLicense(license.LicenseExpression) {
					parent.Licenses = append(parent.Licenses, license.LicenseExpression)
				}
			case v3_0.RelationshipType_Contains:
				if file, ok := files[to.GetID()]; ok {
					parent.Files = append(parent.Files, file)
				} else if child, ok := components[to.GetID()]; ok {
					s.BOM.AddRelationship(parent, child, core.RelationshipContains)
				}
			case v3_0.RelationshipType_DependsOn:
				if child, ok := components[to.GetID()]; ok {
					s.BOM.AddRelationship(parent, child, core.RelationshipDependsOn)
				}
			}
		}
	}
}

// findRootID returns the ID of the package that the document describes.
// The root element of the document is either an SBOM that has the package as the root element or the package itself.
// If there are several root packages, the first one is the root and the others are regular components.
// TODO: decide how to handle documents with several root packages; core.BOM supports only one root.
func findRootID(doc *v3_0.Document) string {
	for _, elem := range doc.RootElements {
		switch e := elem.(type) {
		case *v3_0.SBOM:
			for _, root := range e.RootElements {
				if pkg, ok := root.(*v3_0.Package); ok {
					return pkg.ID
				}
			}
		case *v3_0.Package:
			return e.ID
		}
	}
	return ""
}

func (s *SPDX) parsePackage(pkg *v3_0.Package) (*core.Component, error) {
	var err error
	component := &core.Component{
		Type:    s.parseType(pkg.PrimaryPurpose),
		Name:    pkg.Name,
		Version: pkg.Version,
	}

	// PURL
	if component.PkgIdentifier.PURL, err = s.parsePURL(pkg); err != nil {
		return nil, xerrors.Errorf("purl error: %w", err)
	}

	// Source package
	component.SrcName, component.SrcVersion = spdx.ParseSourceInfo(pkg.SourceInfo)

	// The digests of the package itself
	if digests := s.parseHashes(pkg.VerifiedUsing); len(digests) > 0 {
		component.Files = append(component.Files, core.File{Digests: digests})
	}

	return component, nil
}

func (s *SPDX) parseHashes(methods v3_0.IntegrityMethodList) []digest.SourcedDigest {
	var digests []digest.SourcedDigest
	for _, h := range methods.Hashes() {
		var alg digest.Algorithm
		algorithm := h.GetAlgorithm()
		switch algorithm {
		case v3_0.HashAlgorithm_Sha1:
			alg = digest.SHA1
		case v3_0.HashAlgorithm_Sha256:
			alg = digest.SHA256
		case v3_0.HashAlgorithm_Sha512:
			alg = digest.SHA512
		case v3_0.HashAlgorithm_Md5:
			alg = digest.MD5
		default:
			log.Warn("Unsupported hash algorithm", log.String("algorithm", algorithm.GetID()))
			continue
		}
		digests = append(digests, digest.SourcedDigest{
			Digest: digest.NewDigestFromString(alg, h.GetValue()),
			Source: digest.SourceSBOM,
		})
	}
	return digests
}

// parseType returns the type of the component by the primary purpose of the package.
// Unknown purposes are handled as a library.
func (s *SPDX) parseType(purpose v3_0.SoftwarePurpose) core.ComponentType {
	switch purpose {
	case v3_0.SoftwarePurpose_Container:
		return core.TypeContainerImage
	case v3_0.SoftwarePurpose_DiskImage:
		return core.TypeVM
	case v3_0.SoftwarePurpose_Source:
		return core.TypeFilesystem
	case v3_0.SoftwarePurpose_OperatingSystem:
		return core.TypeOS
	case v3_0.SoftwarePurpose_Application:
		return core.TypeApplication
	case v3_0.SoftwarePurpose_Platform:
		return core.TypePlatform
	default:
		return core.TypeLibrary
	}
}

// parsePURL returns the package URL of the package.
// It is either the software_packageUrl property or an external identifier of the packageUrl type.
func (s *SPDX) parsePURL(pkg *v3_0.Package) (*packageurl.PackageURL, error) {
	purl := string(pkg.PackageURL)
	if purl == "" {
		for _, id := range pkg.ExternalIdentifiers {
			if id.GetType() == v3_0.ExternalIdentifierType_PackageURL {
				purl = id.GetIdentifier()
				break
			}
		}
	}
	if purl == "" {
		return nil, nil
	}

	packageURL, err := packageurl.FromString(purl)
	if err != nil {
		return nil, xerrors.Errorf("failed to parse purl from string: %w", err)
	}
	return &packageURL, nil
}

// isNoLicense returns true if the license expression says that there is no license information.
func isNoLicense(expr string) bool {
	return expr == spdx.NoneField || expr == spdx.NoAssertionField
}
