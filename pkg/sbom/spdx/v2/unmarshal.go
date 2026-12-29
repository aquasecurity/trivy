package v2

import (
	"bytes"
	"io"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/samber/lo"
	"github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/spdx/v2/common"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
	"github.com/spdx/tools-golang/tagvalue"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/sbom/spdx"
)

// relationshipMapping defines how an SPDX relationship type is read.
type relationshipMapping struct {
	relType string // DESCRIBES, CONTAINS or DEPENDS_ON
	inverse bool   // The parent is on the right side, e.g. "child DEPENDENCY_OF parent"
}

// relationshipMappings contains the supported relationship types.
// Other types, such as GENERATED_FROM and OTHER, are ignored as they don't describe dependencies.
// cf. https://spdx.github.io/spdx-spec/v2.3/relationships-between-SPDX-elements/
var relationshipMappings = map[string]relationshipMapping{
	common.TypeRelationshipDescribe:   {relType: RelationShipDescribe},
	"DESCRIBE":                        {relType: RelationShipDescribe},
	common.TypeRelationshipDescribeBy: {relType: RelationShipDescribe, inverse: true},

	common.TypeRelationshipContains:            {relType: RelationShipContains},
	"CONTAIN":                                  {relType: RelationShipContains},
	common.TypeRelationshipContainedBy:         {relType: RelationShipContains, inverse: true},
	common.TypeRelationshipOptionalComponentOf: {relType: RelationShipContains, inverse: true},
	common.TypeRelationshipPackageOf:           {relType: RelationShipContains, inverse: true},

	common.TypeRelationshipDependsOn:       {relType: RelationShipDependsOn},
	common.TypeRelationshipStaticLink:      {relType: RelationShipDependsOn},
	common.TypeRelationshipDynamicLink:     {relType: RelationShipDependsOn},
	common.TypeRelationshipHasPrerequisite: {relType: RelationShipDependsOn},
	common.TypeRelationshipPrerequisiteFor: {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipDependencyOf:    {relType: RelationShipDependsOn, inverse: true},

	// The scope (build, dev, etc.) is not kept, as core.Relationship has no field for it.
	common.TypeRelationshipBuildDependencyOf:    {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipDevDependencyOf:      {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipOptionalDependencyOf: {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipProvidedDependencyOf: {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipTestDependencyOf:     {relType: RelationShipDependsOn, inverse: true},
	common.TypeRelationshipRuntimeDependencyOf:  {relType: RelationShipDependsOn, inverse: true},
}

type SPDX struct {
	*core.BOM

	trivySBOM bool
	pkgFiles  map[common.ElementID]core.File
}

func NewTVDecoder(r io.Reader) *TVDecoder {
	return &TVDecoder{r: r}
}

type TVDecoder struct {
	r io.Reader
}

func (tv *TVDecoder) Decode(v any) error {
	spdxDocument, err := tagvalue.Read(tv.r)
	if err != nil {
		return xerrors.Errorf("failed to load tag-value spdx: %w", err)
	}

	a, ok := v.(*SPDX)
	if !ok {
		return xerrors.Errorf("invalid struct type: tag-value decoder requires SPDX struct")
	}
	if err = a.unmarshal(spdxDocument); err != nil {
		return xerrors.Errorf("failed to unmarshal spdx: %w", err)
	}

	return nil
}

func (s *SPDX) UnmarshalJSON(b []byte) error {
	if s.BOM == nil {
		s.BOM = core.NewBOM(core.Options{})
	}

	spdxDocument, err := json.Read(bytes.NewReader(b))
	if err != nil {
		return xerrors.Errorf("failed to load spdx json: %w", err)
	}

	if err = s.unmarshal(spdxDocument); err != nil {
		return xerrors.Errorf("failed to unmarshal spdx: %w", err)
	}
	return nil
}

func (s *SPDX) unmarshal(spdxDocument *v2_3.Document) error {
	s.trivySBOM = s.isTrivySBOM(spdxDocument)

	if s.pkgFiles == nil {
		s.pkgFiles = make(map[common.ElementID]core.File)
	}

	// Make all relationships point from the parent to the child
	spdxDocument.Relationships = normalizeRelationships(spdxDocument.Relationships)

	// Parse files and find file paths for packages
	s.parseFiles(spdxDocument)

	// Convert all SPDX packages into Trivy components
	components, err := s.parsePackages(spdxDocument)
	if err != nil {
		return xerrors.Errorf("package parse error: %w", err)
	}

	// Parse relationships and build the dependency graph
	for _, rel := range spdxDocument.Relationships {
		// Skip the DESCRIBES relationship.
		if rel.Relationship == RelationShipDescribe {
			continue
		}

		compA, ok := components[rel.RefA.ElementRefID]
		if !ok { // Skip if parent is not Package
			continue
		}

		compB, ok := components[rel.RefB.ElementRefID]
		if !ok { // Skip if child is not Package
			continue
		}

		s.BOM.AddRelationship(compA, compB, s.parseRelationshipType(rel.Relationship))
	}

	return nil
}

// parseFiles parses Relationships and finds filepaths for packages
func (s *SPDX) parseFiles(spdxDocument *v2_3.Document) {
	// A null element in the files array decodes to a nil pointer.
	fileSPDXIdentifierMap := lo.SliceToMap(
		lo.Filter(spdxDocument.Files, func(file *v2_3.File, _ int) bool { return file != nil }),
		func(file *v2_3.File) (common.ElementID, *v2_3.File) {
			return file.FileSPDXIdentifier, file
		})

	for _, rel := range spdxDocument.Relationships {
		if rel.Relationship != RelationShipContains {
			continue
		}

		// hasFiles field is deprecated
		// https://github.com/spdx/tools-golang/issues/171
		// hasFiles values converted in Relationships
		// https://github.com/spdx/tools-golang/pull/201
		if isFile(rel.RefB.ElementRefID) {
			file, ok := fileSPDXIdentifierMap[rel.RefB.ElementRefID]
			if ok {
				// Save filePaths for packages
				// Insert filepath will be later
				s.pkgFiles[rel.RefA.ElementRefID] = core.File{
					Path:    file.FileName,
					Digests: s.unmarshalChecksums(file.Checksums),
				}
			}
			continue
		}
	}
}

func (s *SPDX) parsePackages(spdxDocument *v2_3.Document) (map[common.ElementID]*core.Component, error) {
	// Find a root package
	var rootID common.ElementID
	for _, rel := range spdxDocument.Relationships {
		if rel.RefA.ElementRefID == DocumentSPDXIdentifier && rel.Relationship == RelationShipDescribe {
			rootID = rel.RefB.ElementRefID
			break
		}
	}

	// Convert packages into components
	components := make(map[common.ElementID]*core.Component)
	for _, pkg := range spdxDocument.Packages {
		// A null element in the packages array decodes to a nil pointer.
		if pkg == nil {
			continue
		}
		component, err := s.parsePackage(*pkg)
		if err != nil {
			return nil, xerrors.Errorf("failed to parse package: %w", err)
		}
		components[pkg.PackageSPDXIdentifier] = component

		if pkg.PackageSPDXIdentifier == rootID {
			component.Root = true
		}
		s.BOM.AddComponent(component)
	}
	return components, nil
}

func (s *SPDX) parsePackage(spdxPkg v2_3.Package) (*core.Component, error) {
	var err error
	component := &core.Component{
		Type:    s.parseType(spdxPkg),
		Name:    spdxPkg.PackageName,
		Version: spdxPkg.PackageVersion,
	}

	// SPDX ID
	if spdxPkg.PackageSPDXIdentifier != "" {
		component.PkgIdentifier.SPDXID = common.RenderElementID(spdxPkg.PackageSPDXIdentifier)
	}

	// PURL
	if component.PkgIdentifier.PURL, err = s.parseExternalReferences(spdxPkg.PackageExternalReferences); err != nil {
		return nil, xerrors.Errorf("external references error: %w", err)
	}

	// License
	if !spdx.IsNoLicense(spdxPkg.PackageLicenseDeclared) {
		component.Licenses = strings.Split(spdxPkg.PackageLicenseDeclared, ",")
	}

	// Source package
	component.SrcName, component.SrcVersion = spdx.ParseSourceInfo(spdxPkg.PackageSourceInfo)

	// Files
	var file core.File
	// Take filePath + digest from Files components
	if f, ok := s.pkgFiles[spdxPkg.PackageSPDXIdentifier]; ok {
		file = f
		// Take filePath + digest from Package.Files (old format)
	} else if len(spdxPkg.Files) > 0 {
		spdxFile := spdxPkg.Files[0] // Take the first file name
		file = core.File{
			Path:    spdxFile.FileName,
			Digests: s.unmarshalChecksums(spdxFile.Checksums),
		}
		// Take digest from Package.Checksums
	} else if len(spdxPkg.PackageChecksums) > 0 {
		file.Digests = s.unmarshalChecksums(spdxPkg.PackageChecksums)
	}

	if !file.IsEmpty() {
		component.Files = append(component.Files, file)
	}

	component.Properties = s.parseProperties(&spdxPkg)

	// For backward-compatibility
	// Older Trivy versions put the file path in "sourceInfo" and the package type in "name".
	if s.trivySBOM && component.Type == core.TypeApplication && spdxPkg.PackageSourceInfo != "" {
		component.Name = spdxPkg.PackageSourceInfo
		component.Properties = append(component.Properties, core.Property{
			Name:  core.PropertyType,
			Value: spdxPkg.PackageName,
		})
	}

	return component, nil
}

func (s *SPDX) unmarshalChecksums(checksums []common.Checksum) []digest.SourcedDigest {
	if checksums == nil {
		return nil
	}
	var digests []digest.SourcedDigest
	for _, h := range checksums {
		var alg digest.Algorithm
		switch h.Algorithm {
		case common.SHA1:
			alg = digest.SHA1
		case common.SHA256:
			alg = digest.SHA256
		case common.SHA512:
			alg = digest.SHA512
		case common.MD5:
			alg = digest.MD5
		default:
			log.Warn("Unsupported hash algorithm", log.String("algorithm", string(h.Algorithm)))
			continue
		}
		digests = append(digests, digest.SourcedDigest{
			Digest: digest.NewDigestFromString(alg, h.Value),
			Source: digest.SourceSBOM,
		})
	}
	return digests
}

func (s *SPDX) parseType(pkg v2_3.Package) core.ComponentType {
	id := string(pkg.PackageSPDXIdentifier)
	switch {
	case strings.HasPrefix(id, spdx.ElementOperatingSystem):
		return core.TypeOS
	case strings.HasPrefix(id, spdx.ElementApplication):
		return core.TypeApplication
	case strings.HasPrefix(id, spdx.ElementPackage):
		return core.TypeLibrary
	default:
		return core.TypeLibrary // unknown is handled as a library
	}
}

// normalizeRelationships converts the supported relationships into DESCRIBES, CONTAINS and DEPENDS_ON
// that point from the parent to the child, and drops the others.
func normalizeRelationships(rels []*v2_3.Relationship) []*v2_3.Relationship {
	return lo.Filter(rels, func(rel *v2_3.Relationship, _ int) bool {
		// A null element in the relationships array decodes to a nil pointer.
		if rel == nil {
			return false
		}
		mapping, ok := relationshipMappings[rel.Relationship]
		if !ok {
			return false
		}
		rel.Relationship = mapping.relType
		if mapping.inverse {
			rel.RefA, rel.RefB = rel.RefB, rel.RefA
		}
		return true
	})
}

func (s *SPDX) parseRelationshipType(rel string) core.RelationshipType {
	if rel == RelationShipDependsOn {
		return core.RelationshipDependsOn
	}
	return core.RelationshipContains
}

func (s *SPDX) parseExternalReferences(refs []*v2_3.PackageExternalReference) (*packageurl.PackageURL, error) {
	for _, ref := range refs {
		// Extract the package information from PURL
		if ref.RefType != RefTypePurl || ref.Category != CategoryPackageManager {
			continue
		}

		packageURL, err := packageurl.FromString(ref.Locator)
		if err != nil {
			return nil, xerrors.Errorf("failed to parse purl from string: %w", err)
		}
		return &packageURL, nil
	}
	return nil, nil
}

// parseProperties returns the "Key: Value" statements of the package as properties.
// Trivy stores properties in Annotations, but previous versions stored them in AttributionTexts,
// so both are checked to maintain backward compatibility.
// Only annotations by Trivy, and attribution texts of a Trivy SBOM, are Trivy properties;
// other statements are external ones, even if they have the names of Trivy properties.
func (s *SPDX) parseProperties(spdxPkg *v2_3.Package) []core.Property {
	var props []core.Property
	add := func(statement string, external bool) {
		k, v, ok := strings.Cut(statement, ": ")
		if !ok {
			return
		}
		props = append(props, core.Property{
			Name:     k,
			Value:    v,
			External: external,
		})
	}

	if len(spdxPkg.Annotations) > 0 {
		for _, annotation := range spdxPkg.Annotations {
			add(annotation.AnnotationComment, !isTrivyAnnotator(annotation.Annotator))
		}
	} else {
		for _, attr := range spdxPkg.PackageAttributionTexts {
			add(attr, !s.trivySBOM)
		}
	}
	return props
}

// isTrivyAnnotator reports whether the annotation was made by Trivy ("Tool: trivy-<version>").
func isTrivyAnnotator(annotator common.Annotator) bool {
	return annotator.AnnotatorType == PackageAnnotatorToolField && strings.HasPrefix(annotator.Annotator, spdx.CreatorTool+"-")
}

func (s *SPDX) isTrivySBOM(spdxDocument *v2_3.Document) bool {
	if spdxDocument == nil || spdxDocument.CreationInfo == nil || spdxDocument.CreationInfo.Creators == nil {
		return false
	}

	for _, c := range spdxDocument.CreationInfo.Creators {
		if c.CreatorType == "Tool" && strings.HasPrefix(c.Creator, spdx.CreatorTool) {
			return true
		}
	}
	return false
}

func isFile(elementID common.ElementID) bool {
	return strings.HasPrefix(string(elementID), spdx.ElementFile)
}
