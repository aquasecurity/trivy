package v3

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mitchellh/hashstructure/v2"
	"github.com/samber/lo"
	"github.com/spdx/tools-golang/spdx/v3/v3_0"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	"github.com/aquasecurity/trivy/pkg/sbom/spdx"
	"github.com/aquasecurity/trivy/pkg/types"
)

const (
	creatorOrganization = "aquasecurity"
	creatorTool         = "trivy"

	creationInfoID = "creationinfo"
	sbomID         = "Sbom"

	elementOrganization   = "Organization"
	elementTool           = "Tool"
	elementRelationship   = "Relationship"
	elementAnnotation     = "Annotation"
	elementLicenseExpr    = "LicenseExpression"
	elementLicenseText    = "LicenseText"
	licenseTextComment    = "The license text represents text found in package metadata and may not represent the full text of the license"
	licenseNameTextFormat = "This component is licensed under %q"
)

type Marshaler struct {
	hasher     spdx.Hash
	appVersion string // Trivy version. It is needed for the `createdUsing` field
	logger     *log.Logger
}

type marshalOption func(*Marshaler)

func WithHasher(hasher spdx.Hash) marshalOption {
	return func(opts *Marshaler) {
		opts.hasher = hasher
	}
}

func NewMarshaler(version string, opts ...marshalOption) *Marshaler {
	m := &Marshaler{
		hasher:     hashstructure.Hash,
		appVersion: version,
		logger:     log.WithPrefix(log.PrefixSPDX),
	}

	for _, opt := range opts {
		opt(m)
	}

	return m
}

func (m *Marshaler) MarshalReport(ctx context.Context, report types.Report) (*v3_0.Document, error) {
	// Convert into an intermediate representation
	bom, err := sbomio.NewEncoder().Encode(report)
	if err != nil {
		return nil, xerrors.Errorf("failed to marshal report: %w", err)
	}

	return m.Marshal(ctx, bom)
}

func (m *Marshaler) Marshal(ctx context.Context, bom *core.BOM) (*v3_0.Document, error) {
	root := bom.Root()
	b := m.newBuilder(ctx, root)

	// Component ID => SPDX element
	packages := make(map[string]v3_0.AnyElement)

	var rootPkg *v3_0.Package
	if root != nil {
		// Root package contains OS, OS packages, language-specific packages and so on.
		var err error
		if rootPkg, err = b.rootPackage(root); err != nil {
			return nil, xerrors.Errorf("failed to generate a root package: %w", err)
		}
		packages[root.ID().String()] = rootPkg
	} else {
		// Since we reuse the scanned SBOM, the root component can be empty.
		m.logger.Debug("Root component not found")
	}

	for _, c := range bom.Components() {
		if c.Root {
			continue
		}
		pkg, err := b.libraryPackage(c)
		if err != nil {
			return nil, xerrors.Errorf("spdx package error: %w", err)
		}
		packages[c.ID().String()] = pkg

		if err = b.addLicenses(pkg, c); err != nil {
			return nil, xerrors.Errorf("spdx license error: %w", err)
		}
		if err = b.addFiles(pkg, c); err != nil {
			return nil, xerrors.Errorf("spdx files error: %w", err)
		}
	}

	for id, rels := range bom.Relationships() {
		from, ok := packages[id.String()]
		if !ok {
			continue
		}
		for _, rel := range rels {
			to, ok := packages[rel.Dependency.String()]
			if !ok {
				continue
			}
			b.relate(from, relationshipType(rel.Type), to)
		}
	}

	return b.document(root, rootPkg, lo.Values(packages)), nil
}

// builder holds the state of a single document.
type builder struct {
	*Marshaler

	namespace    string
	creationInfo *v3_0.CreationInfo
	created      time.Time

	organizations map[string]*v3_0.Organization
	files         map[string]*v3_0.File
	licenseExprs  map[string]*v3_0.LicenseExpression
	licenseTexts  map[string]*v3_0.SimpleLicensingText
	relationships map[relationshipKey]*v3_0.Relationship
	annotations   map[string]*v3_0.Annotation
}

type relationshipKey struct {
	from string
	typ  v3_0.RelationshipType
}

func (m *Marshaler) newBuilder(ctx context.Context, root *core.Component) *builder {
	b := &builder{
		Marshaler: m,
		namespace: spdx.RootDocumentNamespace(root),
		// Lock time to use the same time for all elements
		created:       clock.Now(ctx).UTC().Truncate(time.Second),
		organizations: make(map[string]*v3_0.Organization),
		files:         make(map[string]*v3_0.File),
		licenseExprs:  make(map[string]*v3_0.LicenseExpression),
		licenseTexts:  make(map[string]*v3_0.SimpleLicensingText),
		relationships: make(map[relationshipKey]*v3_0.Relationship),
		annotations:   make(map[string]*v3_0.Annotation),
	}
	b.creationInfo = &v3_0.CreationInfo{
		ID:          creationInfoID,
		SpecVersion: v3_0.Version,
		Created:     b.created,
		CreatedBy:   v3_0.AgentList{b.organization(creatorOrganization)},
		CreatedUsing: v3_0.ToolList{&v3_0.Tool{
			ID:   b.iri(elementTool + "-" + creatorTool),
			Name: fmt.Sprintf("%s-%s", creatorTool, m.appVersion),
		}},
	}
	return b
}

// iri returns the IRI of the element with the given local ID.
// The namespace is the same as the document namespace of SPDX 2.3, and the local IDs are the same as the SPDX 2.3 element IDs.
func (b *builder) iri(localID string) string {
	return b.namespace + "#" + localID
}

// organization returns the Organization element with the given name.
func (b *builder) organization(name string) *v3_0.Organization {
	if org, ok := b.organizations[name]; ok {
		return org
	}
	org := &v3_0.Organization{
		ID:   b.iri(b.localID(elementOrganization, name)),
		Name: name,
	}
	b.organizations[name] = org
	return org
}

// localID returns the local ID of the element built from the element type and the value that identifies it.
func (b *builder) localID(elementType string, v any) string {
	id, err := spdx.CalcID(b.hasher, v)
	if err != nil {
		// This must be an unattainable case.
		b.logger.Warn("Unable to calculate SPDX element ID", log.String("type", elementType), log.Err(err))
		return fmt.Sprintf("%s-%v", elementType, v)
	}
	return elementType + "-" + id
}

func (b *builder) rootPackage(root *core.Component) (*v3_0.Package, error) {
	id, err := spdx.RootID(b.hasher, root)
	if err != nil {
		return nil, xerrors.Errorf("failed to get %s package ID: %w", id, err)
	}

	pkg := &v3_0.Package{
		ID:             b.iri(id),
		Name:           root.Name,
		PrimaryPurpose: primaryPurpose(root.Type),
	}
	if location := spdx.PackageDownloadLocation(root); location != spdx.NoneField {
		pkg.DownloadLocation = v3_0.URI(location)
	}
	// When the target is a container image, add PURL to the root package.
	if p := root.PkgIdentifier.PURL; p != nil {
		pkg.PackageURL = v3_0.URI(p.String())
	}
	b.annotate(pkg, root)

	return pkg, nil
}

func (b *builder) libraryPackage(c *core.Component) (*v3_0.Package, error) {
	id, err := spdx.PackageID(b.hasher, c)
	if err != nil {
		return nil, xerrors.Errorf("failed to get package ID: %w", err)
	}
	// The ID of a component of a type without its own ID prefix (e.g. platform) starts with "-".
	// Use the type as the prefix, as it is for the root.
	if strings.HasPrefix(id, "-") {
		id = lo.PascalCase(string(c.Type)) + id
	}

	pkg := &v3_0.Package{
		ID:             b.iri(id),
		Name:           spdx.PackageName(c),
		Version:        c.Version,
		PrimaryPurpose: primaryPurpose(c.Type),
	}
	if p := c.PkgIdentifier.PURL; p != nil {
		pkg.PackageURL = v3_0.URI(p.String())
	}

	// Only library components contain source info and suppliers
	if c.Type == core.TypeLibrary {
		pkg.SourceInfo = spdx.SourceInfo(c)
		if c.Supplier != "" {
			// Always use "Organization" at the moment as it is difficult to distinguish between "Person" or "Organization".
			pkg.SuppliedBy = b.organization(c.Supplier)
		}
	}

	var digests []digest.SourcedDigest
	for _, f := range c.Files {
		// The file digests are stored separately.
		if f.Path != "" {
			continue
		}
		digests = append(digests, f.Digests...)
	}
	pkg.VerifiedUsing = b.hashes(digests)
	b.annotate(pkg, c)

	return pkg, nil
}

// annotate adds the properties of the component that are not in other fields as annotations of the package.
func (b *builder) annotate(pkg *v3_0.Package, c *core.Component) {
	for _, statement := range spdx.PropertyStatements(c) {
		id := b.iri(b.localID(elementAnnotation, []string{pkg.ID, statement}))
		b.annotations[id] = &v3_0.Annotation{
			ID:        id,
			Type:      v3_0.AnnotationType_Other,
			Subject:   pkg,
			Statement: statement,
		}
	}
}

// addLicenses adds the license expression of the library component to the package.
func (b *builder) addLicenses(pkg *v3_0.Package, c *core.Component) error {
	// Only library components contain licenses
	if c.Type != core.TypeLibrary || len(c.Licenses) == 0 {
		return nil
	}

	customLicenses := make(map[string]*v3_0.SimpleLicensingText) // licenseID -> text
	newOtherLicense := func(license string, text bool) string {
		id, element := b.newOtherLicense(license, text)
		customLicenses[id] = element
		return id
	}

	expr := spdx.JoinLicenses(c.Licenses, newOtherLicense)
	normalized, err := spdx.NormalizeLicenseExpression(expr, newOtherLicense)
	if err != nil {
		// Not fail on the invalid license
		b.logger.Warn("Unable to marshal SPDX licenses", log.String("license", expr))
		return nil
	}

	licenseExpr, ok := b.licenseExprs[normalized]
	if !ok {
		licenseExpr = &v3_0.LicenseExpression{
			ID:                b.iri(b.localID(elementLicenseExpr, normalized)),
			LicenseExpression: normalized,
		}
		licenseIDs := lo.Keys(customLicenses)
		sort.Strings(licenseIDs)
		for _, id := range licenseIDs {
			licenseExpr.CustomIdToUris = append(licenseExpr.CustomIdToUris, &v3_0.DictionaryEntry{
				Key:   id,
				Value: customLicenses[id].ID,
			})
		}
		b.licenseExprs[normalized] = licenseExpr
	}

	// The Declared License is what the authors of a project believe govern the package
	b.relate(pkg, v3_0.RelationshipType_HasDeclaredLicense, licenseExpr)
	// The Concluded License is the license the SPDX file creator believes governs the package
	b.relate(pkg, v3_0.RelationshipType_HasConcludedLicense, licenseExpr)
	return nil
}

// newOtherLicense creates the text of a license that is not included in the SPDX license list.
// It returns the ID that is used in the license expression instead of the license.
func (b *builder) newOtherLicense(license string, text bool) (string, *v3_0.SimpleLicensingText) {
	hash := struct {
		License string
		Text    bool
	}{
		License: license,
		Text:    text,
	}
	licenseID, err := spdx.CalcID(b.hasher, hash)
	if err != nil {
		// This must be an unattainable case.
		b.logger.Warn("Unable to calculate SPDX licenses ID", log.String("license", license), log.Err(err))
		licenseID = license
	}

	element := &v3_0.SimpleLicensingText{
		ID: b.iri(elementLicenseText + "-" + licenseID),
	}
	if text {
		element.LicenseText = license
		element.Comment = licenseTextComment
	} else {
		element.Name = license
		element.LicenseText = fmt.Sprintf(licenseNameTextFormat, license)
	}
	b.licenseTexts[element.ID] = element

	return spdx.LicenseRefPrefix + "-" + licenseID, element
}

// addFiles adds the files of the component and the relationships between them and the package.
func (b *builder) addFiles(pkg *v3_0.Package, c *core.Component) error {
	for _, file := range c.Files {
		if file.Path == "" || len(file.Digests) == 0 {
			continue
		}
		id, err := spdx.FileID(b.hasher, file.Path)
		if err != nil {
			return xerrors.Errorf("failed to get %s file ID: %w", file.Path, err)
		}

		f, ok := b.files[id]
		if !ok {
			f = &v3_0.File{
				ID:            b.iri(id),
				Name:          file.Path,
				VerifiedUsing: b.hashes(file.Digests),
			}
			b.files[id] = f
		}
		b.relate(pkg, v3_0.RelationshipType_Contains, f)
	}
	return nil
}

func (b *builder) hashes(digests []digest.SourcedDigest) v3_0.IntegrityMethodList {
	var hashes v3_0.IntegrityMethodList
	for _, d := range digests {
		var alg v3_0.HashAlgorithm
		switch d.Algorithm() {
		case digest.SHA1:
			alg = v3_0.HashAlgorithm_Sha1
		case digest.SHA256:
			alg = v3_0.HashAlgorithm_Sha256
		case digest.SHA512:
			alg = v3_0.HashAlgorithm_Sha512
		case digest.MD5:
			alg = v3_0.HashAlgorithm_Md5
		default:
			b.logger.Warn("Unsupported hash algorithm", log.String("algorithm", d.Algorithm().String()))
			continue
		}
		hashes = append(hashes, &v3_0.Hash{
			Algorithm: alg,
			Value:     d.Value(),
		})
	}
	return hashes
}

// relate adds the relationship to the element.
// Relationships with the same source and type are merged into one relationship.
func (b *builder) relate(from v3_0.AnyElement, typ v3_0.RelationshipType, to v3_0.AnyElement) {
	key := relationshipKey{
		from: from.GetID(),
		typ:  typ,
	}
	rel, ok := b.relationships[key]
	if !ok {
		rel = &v3_0.Relationship{
			From: from,
			Type: typ,
		}
		b.relationships[key] = rel
	}
	rel.To = append(rel.To, to)
}

// document builds the SPDX document from the elements collected by the builder.
func (b *builder) document(root *core.Component, rootPkg *v3_0.Package, pkgs []v3_0.AnyElement) *v3_0.Document {
	elements := pkgs
	elements = append(elements, elementsOf(b.files)...)
	elements = append(elements, elementsOf(b.licenseExprs)...)
	elements = append(elements, elementsOf(b.licenseTexts)...)
	elements = append(elements, elementsOf(b.annotations)...)

	for _, rel := range b.finalizeRelationships() {
		elements = append(elements, rel)
	}

	sbom := &v3_0.SBOM{
		ID:       b.iri(sbomID),
		Elements: elements,
	}
	rootName := spdx.NoRoot
	if root != nil {
		rootName = root.Name
		sbom.RootElements = v3_0.ElementList{rootPkg}
		sbom.SbomTypes = []v3_0.SbomType{sbomType(root.Type)}
	}

	return &v3_0.Document{
		SpdxDocument: v3_0.SpdxDocument{
			// The document namespace is the document ID. The IDs of the elements are in the namespace.
			ID:           b.namespace,
			Name:         rootName,
			CreationInfo: b.creationInfo,
			ProfileConformances: []v3_0.ProfileIdentifierType{
				v3_0.ProfileIdentifierType_Core,
				v3_0.ProfileIdentifierType_Software,
				v3_0.ProfileIdentifierType_SimpleLicensing,
			},
			RootElements: v3_0.ElementList{sbom},
		},
	}
}

// finalizeRelationships sorts the relationship targets and assigns the IDs to the relationships.
func (b *builder) finalizeRelationships() []*v3_0.Relationship {
	rels := lo.Values(b.relationships)
	for _, rel := range rels {
		sort.Slice(rel.To, func(i, j int) bool {
			return rel.To[i].GetID() < rel.To[j].GetID()
		})
		rel.To = slices.CompactFunc(rel.To, func(a, b v3_0.AnyElement) bool {
			return a.GetID() == b.GetID()
		})

		hash := struct {
			From string
			Type string
			To   []string
		}{
			From: rel.From.GetID(),
			Type: rel.Type.GetID(),
			To:   lo.Map(rel.To, func(e v3_0.AnyElement, _ int) string { return e.GetID() }),
		}
		rel.ID = b.iri(b.localID(elementRelationship, hash))
	}
	return rels
}

func elementsOf[V v3_0.AnyElement](m map[string]V) []v3_0.AnyElement {
	return lo.Map(lo.Values(m), func(e V, _ int) v3_0.AnyElement {
		return e
	})
}

// primaryPurpose returns the purpose of the component.
func primaryPurpose(t core.ComponentType) v3_0.SoftwarePurpose {
	switch t {
	case core.TypeContainerImage:
		return v3_0.SoftwarePurpose_Container
	case core.TypeVM:
		return v3_0.SoftwarePurpose_DiskImage
	case core.TypeFilesystem, core.TypeRepository:
		return v3_0.SoftwarePurpose_Source
	case core.TypeOS:
		return v3_0.SoftwarePurpose_OperatingSystem
	case core.TypeApplication:
		return v3_0.SoftwarePurpose_Application
	case core.TypePlatform:
		return v3_0.SoftwarePurpose_Platform
	case core.TypeLibrary:
		return v3_0.SoftwarePurpose_Library
	default:
		return v3_0.SoftwarePurpose_Library
	}
}

// sbomType returns the type of the SBOM by the type of the scanned target.
func sbomType(t core.ComponentType) v3_0.SbomType {
	switch t {
	case core.TypeFilesystem, core.TypeRepository:
		return v3_0.SbomType_Source
	default:
		return v3_0.SbomType_Analyzed
	}
}

func relationshipType(relType core.RelationshipType) v3_0.RelationshipType {
	switch relType {
	case core.RelationshipContains:
		return v3_0.RelationshipType_Contains
	case core.RelationshipDescribes:
		return v3_0.RelationshipType_Describes
	default:
		return v3_0.RelationshipType_DependsOn
	}
}

// Write writes the document as JSON-LD.
// The elements are sorted by their IDs, because the order of the elements in the library output is random.
func Write(doc *v3_0.Document, w io.Writer) error {
	var buf bytes.Buffer
	if err := doc.Write(&buf); err != nil {
		return xerrors.Errorf("failed to marshal SPDX document: %w", err)
	}

	var out struct {
		Context json.RawMessage  `json:"@context"`
		Graph   []map[string]any `json:"@graph"`
	}
	dec := json.NewDecoder(&buf)
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return xerrors.Errorf("failed to unmarshal SPDX document: %w", err)
	}

	for _, node := range out.Graph {
		// The element list is a set
		if elements, ok := node["element"].([]any); ok {
			sort.Slice(elements, func(i, j int) bool {
				return fmt.Sprint(elements[i]) < fmt.Sprint(elements[j])
			})
		}
	}
	sort.Slice(out.Graph, func(i, j int) bool {
		return nodeID(out.Graph[i]) < nodeID(out.Graph[j])
	})

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// nodeID returns the ID of the graph node: spdxId for the elements and @id for the other nodes.
func nodeID(node map[string]any) string {
	if id, ok := node["spdxId"].(string); ok {
		return id
	}
	id, _ := node["@id"].(string)
	return id
}
