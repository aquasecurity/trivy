package v3

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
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
	"github.com/aquasecurity/trivy/pkg/uuid"
)

const (
	creationInfoID = "creationinfo"
	sbomID         = "Sbom"

	// Prefixes of the element IDs, e.g. "Agent-<hash>".
	// They are not SPDX type names: the type of a license text is "simplelicensing_SimpleLicensingText".
	elementOrganization          = "Organization"
	elementAgent                 = "Agent"
	elementTool                  = "Tool"
	elementRelationship          = "Relationship"
	elementAnnotation            = "Annotation"
	elementLicenseExpr           = "LicenseExpression"
	elementLicenseText           = "LicenseText"
	elementVulnerability         = "Vulnerability"
	elementCvssV2                = "CvssV2"
	elementCvssV3                = "CvssV3"
	elementCvssV4                = "CvssV4"
	elementVexAffected           = "VexAffected"
	elementVexUnderInvestigation = "VexUnderInvestigation"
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

	// The IDs of all the components, including the root
	ids := make(map[uuid.UUID]string)
	for id, c := range bom.Components() {
		pkgID, err := spdx.PackageID(m.hasher, c)
		if err != nil {
			return nil, xerrors.Errorf("failed to get %s package ID: %w", c.Name, err)
		}
		ids[id] = pkgID
	}

	namespace, err := m.documentNamespace(bom, ids)
	if err != nil {
		return nil, xerrors.Errorf("failed to calculate the document namespace: %w", err)
	}
	state := m.newDocState(ctx, namespace)

	if root != nil {
		// The root package is the scanned target, such as a container image or a repository.
		if err := state.addRootPackage(root); err != nil {
			return nil, xerrors.Errorf("failed to generate a root package: %w", err)
		}
	} else {
		// Since we reuse the scanned SBOM, the root component can be empty.
		m.logger.Debug("Root component not found")
	}

	for _, c := range bom.Components() {
		if c.Root {
			continue
		}
		if err := state.addPackage(c, ids[c.ID()]); err != nil {
			return nil, xerrors.Errorf("spdx package error: %w", err)
		}
	}

	for id, rels := range bom.Relationships() {
		from, ok := state.packages[id.String()]
		if !ok {
			continue
		}
		for _, rel := range rels {
			to, ok := state.packages[rel.Dependency.String()]
			if !ok {
				continue
			}
			state.addRelationship(from, relationshipType(rel.Type), to)
		}
	}

	state.addVulnerabilities(bom.Vulnerabilities())

	return state.document(root), nil
}

// docState holds the state of a single document that is being marshaled.
// The elements are shared by pointers, so each of them is created once and reused.
type docState struct {
	hasher spdx.Hash
	logger *log.Logger

	namespace    string
	creationInfo *v3_0.CreationInfo

	packages        map[string]*v3_0.Package // core component ID => package
	agents          map[string]*v3_0.Agent
	organizations   map[string]*v3_0.Organization
	files           map[string]*v3_0.File
	licenseExprs    map[string]*v3_0.LicenseExpression
	licenseTexts    map[string]*v3_0.SimpleLicensingText
	relationships   map[relationshipKey]*v3_0.Relationship
	annotations     map[string]*v3_0.Annotation
	vulnerabilities map[string]*v3_0.Vulnerability // vulnerability ID => vulnerability
	assessments     map[string]v3_0.AnyElement     // element ID => vulnerability assessment
}

type relationshipKey struct {
	from string
	typ  v3_0.RelationshipType
}

// relationshipIDFields are the fields that identify a relationship; their hash is the local ID of the element.
type relationshipIDFields struct {
	From string
	Type string
	To   []string
}

// annotationIDFields are the fields that identify an annotation; their hash is the local ID of the element.
type annotationIDFields struct {
	Subject   string
	Statement string
}

func (m *Marshaler) newDocState(ctx context.Context, namespace string) *docState {
	s := &docState{
		hasher:          m.hasher,
		logger:          m.logger,
		namespace:       namespace,
		packages:        make(map[string]*v3_0.Package),
		agents:          make(map[string]*v3_0.Agent),
		organizations:   make(map[string]*v3_0.Organization),
		files:           make(map[string]*v3_0.File),
		licenseExprs:    make(map[string]*v3_0.LicenseExpression),
		licenseTexts:    make(map[string]*v3_0.SimpleLicensingText),
		relationships:   make(map[relationshipKey]*v3_0.Relationship),
		annotations:     make(map[string]*v3_0.Annotation),
		vulnerabilities: make(map[string]*v3_0.Vulnerability),
		assessments:     make(map[string]v3_0.AnyElement),
	}
	s.creationInfo = &v3_0.CreationInfo{
		ID:          creationInfoID,
		SpecVersion: v3_0.Version,
		// All elements share the creation info, so they have the same creation time.
		Created: clock.Now(ctx).UTC().Truncate(time.Second),
		CreatedBy: v3_0.AgentList{
			s.organization(spdx.CreatorOrganization),
		},
		CreatedUsing: v3_0.ToolList{
			&v3_0.Tool{
				ID:   s.iri(elementTool + "-" + spdx.CreatorTool),
				Name: spdx.ToolName(m.appVersion),
			},
		},
	}
	return s
}

// documentNamespace returns the namespace of the element IRIs.
// The namespace ends with the hash of the content of the document,
// so the same scan has the same IDs, and different documents have different IDs.
// The creation time is not part of the hash.
// The name of the root can contain characters that are not allowed in an IRI, e.g. spaces, "#" and "?",
// so the path of the namespace is percent-encoded.
func (m *Marshaler) documentNamespace(bom *core.BOM, ids map[uuid.UUID]string) (string, error) {
	components := lo.Values(ids)
	sort.Strings(components)

	type relationship struct {
		From string
		Type core.RelationshipType
		To   string
	}
	var relationships []relationship
	for from, rels := range bom.Relationships() {
		for _, rel := range rels {
			relationships = append(relationships, relationship{
				From: ids[from],
				Type: rel.Type,
				To:   ids[rel.Dependency],
			})
		}
	}
	slices.SortFunc(relationships, func(a, b relationship) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.Type, b.Type), cmp.Compare(a.To, b.To))
	})

	// The vulnerabilities detected in the packages.
	type detection struct {
		Package       string
		Vulnerability string
	}
	var detections []detection
	for id, vulns := range bom.Vulnerabilities() {
		for _, v := range vulns {
			detections = append(detections, detection{
				Package:       ids[id],
				Vulnerability: v.ID,
			})
		}
	}
	slices.SortFunc(detections, func(a, b detection) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.Vulnerability, b.Vulnerability))
	})

	content := struct {
		ToolVersion     string
		Components      []string
		Relationships   []relationship
		Vulnerabilities []detection
	}{
		ToolVersion:     m.appVersion,
		Components:      components,
		Relationships:   relationships,
		Vulnerabilities: detections,
	}
	hash, err := spdx.CalcID(m.hasher, content)
	if err != nil {
		return "", err
	}

	path := strings.TrimPrefix(spdx.RootDocumentNamespaceWithID(bom.Root(), hash), spdx.DocumentNamespace)
	return spdx.DocumentNamespace + (&url.URL{Path: path}).EscapedPath(), nil
}

// iri returns the IRI of the element with the given local ID.
// The namespace is built by documentNamespace.
// The local IDs of the root, the packages and the files are the same as the SPDX 2.3 element IDs.
func (s *docState) iri(localID string) string {
	return s.namespace + "#" + localID
}

// agent returns the Agent element with the given name.
// Agent is used when it is unknown whether the agent is a person, an organization or software.
func (s *docState) agent(name string) *v3_0.Agent {
	if a, ok := s.agents[name]; ok {
		return a
	}
	a := &v3_0.Agent{
		ID:   s.elementIRI(elementAgent, name),
		Name: name,
	}
	s.agents[name] = a
	return a
}

func (s *docState) organization(name string) *v3_0.Organization {
	if o, ok := s.organizations[name]; ok {
		return o
	}
	o := &v3_0.Organization{
		ID:   s.elementIRI(elementOrganization, name),
		Name: name,
	}
	s.organizations[name] = o
	return o
}

// elementIRI returns the IRI of the element whose local ID is built from the element type and the value that identifies it.
func (s *docState) elementIRI(elementType string, v any) string {
	id, err := spdx.CalcID(s.hasher, v)
	if err != nil {
		// This must be an unattainable case.
		s.logger.Warn("Unable to calculate SPDX element ID", log.String("type", elementType), log.Err(err))
		return s.iri(fmt.Sprintf("%s-%v", elementType, v))
	}
	return s.iri(elementType + "-" + id)
}

// addRootPackage adds the package of the scan target.
func (s *docState) addRootPackage(root *core.Component) error {
	id, err := spdx.RootID(s.hasher, root)
	if err != nil {
		return xerrors.Errorf("failed to get %s package ID: %w", root.Name, err)
	}

	pkg := &v3_0.Package{
		ID:             s.iri(id),
		Name:           root.Name,
		PrimaryPurpose: primaryPurpose(root.Type),
	}
	if location := spdx.PackageDownloadLocation(root); location != spdx.NoneField {
		pkg.DownloadLocation = v3_0.URI(location)
	}
	// The root has a PURL if the target is a container image with a repo digest (pkg:oci) or a scanned SBOM.
	if p := root.PkgIdentifier.PURL; p != nil {
		pkg.PackageURL = v3_0.URI(p.String())
	}
	s.addAnnotations(pkg, root)
	s.packages[root.ID().String()] = pkg

	return nil
}

// addPackage adds the package of a non-root component of any type with its licenses and files.
func (s *docState) addPackage(c *core.Component, id string) error {
	// PackageID has a prefix only for the OS, application and library types,
	// so the ID of another type starts with "-", e.g. "-1bc9b21ab626a71" for a platform.
	// Prefix it with the type, as the root does: "Platform-1bc9b21ab626a71".
	if strings.HasPrefix(id, "-") {
		id = lo.PascalCase(string(c.Type)) + id
	}

	pkg := &v3_0.Package{
		ID:             s.iri(id),
		Name:           spdx.PackageName(c),
		Version:        c.Version,
		PrimaryPurpose: primaryPurpose(c.Type),
	}
	if p := c.PkgIdentifier.PURL; p != nil {
		pkg.PackageURL = v3_0.URI(p.String())
	}

	pkg.SourceInfo = spdx.SourceInfo(c)
	if c.Supplier != "" {
		pkg.SuppliedBy = s.agent(c.Supplier)
	}

	var digests []digest.SourcedDigest
	for _, f := range c.Files {
		// The file digests are stored separately.
		if f.Path != "" {
			continue
		}
		digests = append(digests, f.Digests...)
	}
	pkg.VerifiedUsing = s.hashes(digests)
	s.addAnnotations(pkg, c)
	s.packages[c.ID().String()] = pkg

	if err := s.addLicenses(pkg, c); err != nil {
		return xerrors.Errorf("spdx license error: %w", err)
	}
	if err := s.addFiles(pkg, c); err != nil {
		return xerrors.Errorf("spdx files error: %w", err)
	}
	return nil
}

// addAnnotations adds the properties of the component that are not in other fields as annotations of the package.
func (s *docState) addAnnotations(pkg *v3_0.Package, c *core.Component) {
	for _, statement := range spdx.PropertyStatements(c) {
		s.addAnnotation(pkg, statement)
	}
}

// addAnnotation adds the annotation with the "Key: Value" statement to the element.
func (s *docState) addAnnotation(subject v3_0.AnyElement, statement string) {
	id := s.elementIRI(elementAnnotation, annotationIDFields{Subject: subject.GetID(), Statement: statement})
	s.annotations[id] = &v3_0.Annotation{
		ID:        id,
		Type:      v3_0.AnnotationType_Other,
		Subject:   subject,
		Statement: statement,
	}
}

// addLicenses adds the license expression of the component to the package.
func (s *docState) addLicenses(pkg *v3_0.Package, c *core.Component) error {
	if len(c.Licenses) == 0 {
		return nil
	}

	normalized, others, err := spdx.NormalizeLicenses(s.hasher, c.Licenses)
	if err != nil {
		// Not fail on the invalid license
		s.logger.Warn("Unable to marshal SPDX licenses", log.Err(err))
		return nil
	}

	licenseExpr, ok := s.licenseExprs[normalized]
	if !ok {
		licenseExpr = &v3_0.LicenseExpression{
			ID:                s.elementIRI(elementLicenseExpr, normalized),
			LicenseExpression: normalized,
		}
		for _, other := range others {
			licenseExpr.CustomIdToUris = append(licenseExpr.CustomIdToUris, &v3_0.DictionaryEntry{
				Key:   other.ID,
				Value: s.addLicenseText(other).ID,
			})
		}
		s.licenseExprs[normalized] = licenseExpr
	}

	// The Declared License is what the authors of a project believe govern the package
	s.addRelationship(pkg, v3_0.RelationshipType_HasDeclaredLicense, licenseExpr)
	// The Concluded License is the license the SPDX file creator believes governs the package
	s.addRelationship(pkg, v3_0.RelationshipType_HasConcludedLicense, licenseExpr)
	return nil
}

// addLicenseText adds the text of a license that is not included in the SPDX license list.
func (s *docState) addLicenseText(other spdx.OtherLicense) *v3_0.SimpleLicensingText {
	// The text has the same hash as the license ID: LicenseRef-<hash> -> LicenseText-<hash>.
	id := s.iri(elementLicenseText + strings.TrimPrefix(other.ID, spdx.LicenseRefPrefix))
	element := &v3_0.SimpleLicensingText{
		ID:          id,
		Name:        other.Name,
		LicenseText: other.Text,
		Comment:     other.Comment,
	}
	s.licenseTexts[id] = element
	return element
}

// addFiles adds the files of the component and the relationships between them and the package.
func (s *docState) addFiles(pkg *v3_0.Package, c *core.Component) error {
	for _, file := range c.Files {
		if file.Path == "" || len(file.Digests) == 0 {
			continue
		}
		id, err := spdx.FileID(s.hasher, file.Path)
		if err != nil {
			return xerrors.Errorf("failed to get %s file ID: %w", file.Path, err)
		}

		f, ok := s.files[id]
		if !ok {
			f = &v3_0.File{
				ID:            s.iri(id),
				Name:          file.Path,
				VerifiedUsing: s.hashes(file.Digests),
			}
			s.files[id] = f
		}
		s.addRelationship(pkg, v3_0.RelationshipType_Contains, f)
	}
	return nil
}

func (s *docState) hashes(digests []digest.SourcedDigest) v3_0.IntegrityMethodList {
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
			s.logger.Warn("Unsupported hash algorithm", log.String("algorithm", d.Algorithm().String()))
			continue
		}
		hashes = append(hashes, &v3_0.Hash{
			Algorithm: alg,
			Value:     d.Value(),
		})
	}
	return hashes
}

// addRelationship adds the relationship to the element.
// Relationships with the same source and type are merged into one relationship.
func (s *docState) addRelationship(from v3_0.AnyElement, typ v3_0.RelationshipType, to v3_0.AnyElement) {
	key := relationshipKey{
		from: from.GetID(),
		typ:  typ,
	}
	rel, ok := s.relationships[key]
	if !ok {
		rel = &v3_0.Relationship{
			From: from,
			Type: typ,
		}
		s.relationships[key] = rel
	}
	rel.To = append(rel.To, to)
}

// document builds the SPDX document from the collected elements.
func (s *docState) document(root *core.Component) *v3_0.Document {
	elements := elementsOf(s.packages)
	elements = append(elements, elementsOf(s.files)...)
	elements = append(elements, elementsOf(s.licenseExprs)...)
	elements = append(elements, elementsOf(s.licenseTexts)...)
	elements = append(elements, elementsOf(s.annotations)...)
	elements = append(elements, elementsOf(s.vulnerabilities)...)
	elements = append(elements, elementsOf(s.assessments)...)

	for _, rel := range s.finalizeRelationships() {
		elements = append(elements, rel)
	}

	sbom := &v3_0.SBOM{
		ID:       s.iri(sbomID),
		Elements: elements,
	}
	rootName := spdx.NoRoot
	if root != nil {
		rootName = root.Name
		sbom.RootElements = v3_0.ElementList{s.packages[root.ID().String()]}
		sbom.SbomTypes = sbomTypes(root.Type)
	}

	return &v3_0.Document{
		// The document namespace is the document ID. The IDs of the elements are in the namespace.
		ID:                  s.namespace,
		Name:                rootName,
		CreationInfo:        s.creationInfo,
		ProfileConformances: s.profiles(),
		RootElements:        v3_0.ElementList{sbom},
	}
}

// profiles returns the profiles of the elements in the document.
// The SBOM and the root package are in the Software profile, so the document always has its elements.
func (s *docState) profiles() []v3_0.ProfileIdentifierType {
	profiles := []v3_0.ProfileIdentifierType{
		v3_0.ProfileIdentifierType_Core,
		v3_0.ProfileIdentifierType_Software,
	}
	if len(s.licenseExprs) > 0 || len(s.licenseTexts) > 0 {
		profiles = append(profiles, v3_0.ProfileIdentifierType_SimpleLicensing)
	}
	if len(s.vulnerabilities) > 0 {
		profiles = append(profiles, v3_0.ProfileIdentifierType_Security)
	}
	return profiles
}

// finalizeRelationships sorts the relationship targets and assigns the IDs to the relationships.
// addRelationship merges the relationships with the same source and type into one,
// so the targets are complete only after all the elements are added.
// The targets are sorted and deduplicated to make the output stable.
// The ID is the hash of the source, the type and the targets, so a relationship with other targets gets another ID.
func (s *docState) finalizeRelationships() []*v3_0.Relationship {
	rels := lo.Values(s.relationships)
	for _, rel := range rels {
		rel.To = sortedElements(rel.To)

		id := relationshipIDFields{
			From: rel.From.GetID(),
			Type: rel.Type.GetID(),
			To:   lo.Map(rel.To, func(e v3_0.AnyElement, _ int) string { return e.GetID() }),
		}
		rel.ID = s.elementIRI(elementRelationship, id)
	}
	return rels
}

// sortedElements sorts the elements by their IDs and removes the duplicates.
func sortedElements(elements v3_0.ElementList) v3_0.ElementList {
	sort.Slice(elements, func(i, j int) bool {
		return elements[i].GetID() < elements[j].GetID()
	})
	return slices.CompactFunc(elements, func(a, b v3_0.AnyElement) bool {
		return a.GetID() == b.GetID()
	})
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
	default:
		return v3_0.SoftwarePurpose_Library
	}
}

// sbomTypes returns the type of the SBOM by the type of the scanned target.
// A filesystem root comes from a project directory, an unpacked system (rootfs) or another SBOM,
// so its SBOM type is unknown and it is not written.
func sbomTypes(t core.ComponentType) []v3_0.SbomType {
	switch t {
	case core.TypeContainerImage, core.TypeVM:
		return []v3_0.SbomType{v3_0.SbomType_Analyzed}
	case core.TypeRepository:
		return []v3_0.SbomType{v3_0.SbomType_Source}
	default:
		return nil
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
