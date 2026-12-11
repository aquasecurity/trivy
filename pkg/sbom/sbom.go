package sbom

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"strings"

	"github.com/in-toto/in-toto-golang/in_toto"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/attestation"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/sbom/cyclonedx"
	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	spdxv2 "github.com/aquasecurity/trivy/pkg/sbom/spdx/v2"
	spdxv3 "github.com/aquasecurity/trivy/pkg/sbom/spdx/v3"
	"github.com/aquasecurity/trivy/pkg/types"
)

type Format string

const (
	FormatCycloneDXJSON       Format = "cyclonedx-json"
	FormatCycloneDXXML        Format = "cyclonedx-xml"
	FormatSPDXJSON            Format = "spdx-json"
	FormatSPDX3JSON           Format = "spdx3-json"
	FormatSPDXTV              Format = "spdx-tv"
	FormatSPDXXML             Format = "spdx-xml"
	FormatAttestCycloneDXJSON Format = "attest-cyclonedx-json"
	FormatAttestSPDXJSON      Format = "attest-spdx-json"
	FormatAttestSPDX3JSON     Format = "attest-spdx3-json"
	FormatUnknown             Format = "unknown"

	// FormatSigstoreBundleCycloneDXJSON is used for Sigstore bundle format containing CycloneDX SBOM attestation.
	// This format is produced by Cosign v3+ with the new bundle format.
	// ref. https://github.com/sigstore/cosign/blob/main/specs/BUNDLE_SPEC.md
	FormatSigstoreBundleCycloneDXJSON Format = "sigstore-bundle-cyclonedx-json"

	// FormatSigstoreBundleSPDXJSON is used for Sigstore bundle format containing SPDX SBOM attestation.
	FormatSigstoreBundleSPDXJSON Format = "sigstore-bundle-spdx-json"

	// FormatSigstoreBundleSPDX3JSON is used for Sigstore bundle format containing SPDX 3.0 SBOM attestation.
	FormatSigstoreBundleSPDX3JSON Format = "sigstore-bundle-spdx3-json"

	// FormatLegacyCosignAttestCycloneDXJSON is used to support the older format of CycloneDX JSON Attestation
	// produced by the Cosign V1.
	// ref. https://github.com/sigstore/cosign/pull/2718
	FormatLegacyCosignAttestCycloneDXJSON Format = "legacy-cosign-attest-cyclonedx-json"

	// PredicateCycloneDXBeforeV05 is the PredicateCycloneDX value defined in in-toto-golang before v0.5.0.
	// This is necessary for backward-compatible SBOM detection.
	// ref. https://github.com/in-toto/in-toto-golang/pull/188
	PredicateCycloneDXBeforeV05 = "https://cyclonedx.org/schema"

	// PredicateSPDXV23 and PredicateSPDXV3 are the versioned predicate types of SPDX documents.
	// in_toto.PredicateSPDX is used for any SPDX version, e.g. by "cosign attest --type spdxjson".
	// ref. https://github.com/in-toto/attestation/blob/50bf01716982189898823e90586075f37cd9bb7d/spec/predicates/spdx2.md
	// ref. https://github.com/in-toto/attestation/blob/50bf01716982189898823e90586075f37cd9bb7d/spec/predicates/spdx3.md
	PredicateSPDXV23 = "https://spdx.dev/Document/v2.3"
	PredicateSPDXV3  = "https://spdx.dev/Document/v3"

	// SigstoreBundleMediaType is the media type for Sigstore bundles v0.3
	// ref. https://github.com/sigstore/protobuf-specs/blob/main/protos/sigstore_bundle.proto
	SigstoreBundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

var ErrUnknownFormat = xerrors.New("Unknown SBOM format")

type cdxHeader struct {
	// XML specific field
	XMLNS string `json:"-" xml:"xmlns,attr"`

	// JSON specific field
	BOMFormat string `json:"bomFormat" xml:"-"`
}

type spdxHeader struct {
	SpdxID string `json:"SPDXID"`
}

type spdx3Header struct {
	// The SPDX 3.0 JSON schema requires the context to be a single string, not an array.
	Context string `json:"@context"`
}

// sigstoreBundle represents the structure of a Sigstore bundle
// ref. https://github.com/sigstore/cosign/blob/main/specs/BUNDLE_SPEC.md
type sigstoreBundle struct {
	MediaType    string          `json:"mediaType"`
	DSSEEnvelope json.RawMessage `json:"dsseEnvelope"`
}

func IsCycloneDXJSON(r io.ReadSeeker) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, xerrors.Errorf("seek error: %w", err)
	}

	var cdxBom cdxHeader
	if err := json.NewDecoder(r).Decode(&cdxBom); err == nil {
		if cdxBom.BOMFormat == "CycloneDX" {
			return true, nil
		}
	}
	return false, nil
}
func IsCycloneDXXML(r io.ReadSeeker) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, xerrors.Errorf("seek error: %w", err)
	}

	var cdxBom cdxHeader
	if err := xml.NewDecoder(r).Decode(&cdxBom); err == nil {
		if strings.HasPrefix(cdxBom.XMLNS, "http://cyclonedx.org") {
			return true, nil
		}
	}
	return false, nil
}

func IsSPDXJSON(r io.ReadSeeker) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, xerrors.Errorf("seek error: %w", err)
	}

	var spdxBom spdxHeader
	if err := json.NewDecoder(r).Decode(&spdxBom); err == nil {
		if spdxBom.SpdxID == "SPDXRef-DOCUMENT" {
			return true, nil
		}
	}
	return false, nil
}

// IsSPDX3JSON checks whether the SBOM is an SPDX 3.0.x JSON-LD document by its context.
// The file name is not taken into account, because SPDX 3.0 documents are also written to *.spdx.json files.
func IsSPDX3JSON(r io.ReadSeeker) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, xerrors.Errorf("seek error: %w", err)
	}

	var header spdx3Header
	if err := json.NewDecoder(r).Decode(&header); err != nil {
		return false, nil
	}

	return isSPDX3Context(header.Context), nil
}

// isSPDX3Context returns true if the JSON-LD context is the context of SPDX 3.0.
func isSPDX3Context(jsonLDContext string) bool {
	// e.g. https://spdx.org/rdf/3.0.1/spdx-context.jsonld
	return strings.HasPrefix(jsonLDContext, "https://spdx.org/rdf/3.0.") &&
		strings.HasSuffix(jsonLDContext, "/spdx-context.jsonld")
}

func IsSPDXTV(r io.ReadSeeker) (bool, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return false, xerrors.Errorf("seek error: %w", err)
	}

	if scanner := bufio.NewScanner(r); scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "SPDX") {
			return true, nil
		}
	}
	return false, nil
}

func DetectFormat(r io.ReadSeeker) (Format, error) {
	// Rewind the SBOM file at the end
	defer r.Seek(0, io.SeekStart)

	// Try CycloneDX JSON
	if ok, err := IsCycloneDXJSON(r); err != nil {
		return FormatUnknown, err
	} else if ok {
		return FormatCycloneDXJSON, nil
	}

	// Try CycloneDX XML
	if ok, err := IsCycloneDXXML(r); err != nil {
		return FormatUnknown, err
	} else if ok {
		return FormatCycloneDXXML, nil
	}

	// Try SPDX 3.0 JSON
	if ok, err := IsSPDX3JSON(r); err != nil {
		return FormatUnknown, err
	} else if ok {
		return FormatSPDX3JSON, nil
	}

	// Try SPDX json
	if ok, err := IsSPDXJSON(r); err != nil {
		return FormatUnknown, err
	} else if ok {
		return FormatSPDXJSON, nil
	}

	// Try SPDX tag-value
	if ok, err := IsSPDXTV(r); err != nil {
		return FormatUnknown, err
	} else if ok {
		return FormatSPDXTV, nil
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return FormatUnknown, xerrors.Errorf("seek error: %w", err)
	}

	// Try in-toto attestation (CycloneDX or SPDX)
	format, ok := decodeAttestationFormat(r)
	if ok {
		return format, nil
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return FormatUnknown, xerrors.Errorf("seek error: %w", err)
	}

	// Try Sigstore bundle
	format, ok = decodeSigstoreBundleFormat(r)
	if ok {
		return format, nil
	}

	return FormatUnknown, nil
}

func decodeAttestationFormat(r io.ReadSeeker) (Format, bool) {
	var s attestation.Statement

	if err := json.NewDecoder(r).Decode(&s); err != nil {
		return "", false
	}

	if s.Predicate == nil {
		return "", false
	}

	m, ok := s.Predicate.(map[string]any)
	if !ok {
		return "", false
	}

	// Check CycloneDX
	if s.PredicateType == in_toto.PredicateCycloneDX || s.PredicateType == PredicateCycloneDXBeforeV05 {
		if _, ok := m["Data"]; ok {
			return FormatLegacyCosignAttestCycloneDXJSON, true
		}
		return FormatAttestCycloneDXJSON, true
	}

	// Check SPDX
	if isSPDXPredicateType(s.PredicateType) {
		switch spdxPredicateFormat(m) {
		case FormatSPDXJSON:
			return FormatAttestSPDXJSON, true
		case FormatSPDX3JSON:
			return FormatAttestSPDX3JSON, true
		}
	}

	return "", false
}

// isSPDXPredicateType returns true if the predicate type of the in-toto attestation is an SPDX document.
func isSPDXPredicateType(predicateType string) bool {
	switch predicateType {
	case in_toto.PredicateSPDX, PredicateSPDXV23, PredicateSPDXV3:
		return true
	}
	return false
}

// spdxPredicateFormat returns the format of the SPDX document in the predicate of an in-toto attestation.
// The version is detected from the content of the predicate,
// because in_toto.PredicateSPDX doesn't tell the version.
func spdxPredicateFormat(predicate map[string]any) Format {
	if spdxID, ok := predicate["SPDXID"].(string); ok && spdxID == "SPDXRef-DOCUMENT" {
		return FormatSPDXJSON
	}
	if jsonLDContext, ok := predicate["@context"].(string); ok && isSPDX3Context(jsonLDContext) {
		return FormatSPDX3JSON
	}
	return FormatUnknown
}

func decodeSigstoreBundleFormat(r io.ReadSeeker) (Format, bool) {
	var bundle sigstoreBundle
	if err := json.NewDecoder(r).Decode(&bundle); err != nil {
		return "", false
	}

	// Check if the media type indicates a Sigstore bundle
	if bundle.MediaType != SigstoreBundleMediaType {
		return "", false
	}

	if bundle.DSSEEnvelope == nil {
		return "", false
	}

	// Parse the DSSE envelope to determine the SBOM format
	var s attestation.Statement
	if err := json.Unmarshal(bundle.DSSEEnvelope, &s); err != nil {
		return "", false
	}

	if s.Predicate == nil {
		return "", false
	}

	switch {
	case s.PredicateType == in_toto.PredicateCycloneDX || s.PredicateType == PredicateCycloneDXBeforeV05:
		return FormatSigstoreBundleCycloneDXJSON, true
	case isSPDXPredicateType(s.PredicateType):
		m, ok := s.Predicate.(map[string]any)
		if !ok {
			return "", false
		}
		switch spdxPredicateFormat(m) {
		case FormatSPDXJSON:
			return FormatSigstoreBundleSPDXJSON, true
		case FormatSPDX3JSON:
			return FormatSigstoreBundleSPDX3JSON, true
		}
	}

	return "", false
}

func Decode(ctx context.Context, f io.Reader, format Format) (types.SBOM, error) {
	var (
		v       any
		bom     *core.BOM
		decoder interface{ Decode(any) error }
	)

	switch format {
	case FormatCycloneDXJSON:
		bom = core.NewBOM(core.Options{GenerateBOMRef: true})
		v = &cyclonedx.BOM{BOM: bom}
		decoder = json.NewDecoder(f)
	case FormatAttestCycloneDXJSON:
		// dsse envelope
		//   => in-toto attestation
		//     => CycloneDX JSON
		bom = core.NewBOM(core.Options{GenerateBOMRef: true})
		v = &attestation.Statement{
			Predicate: &cyclonedx.BOM{BOM: bom},
		}
		decoder = json.NewDecoder(f)
	case FormatLegacyCosignAttestCycloneDXJSON:
		// dsse envelope
		//   => in-toto attestation
		//     => cosign predicate
		//       => CycloneDX JSON
		bom = core.NewBOM(core.Options{GenerateBOMRef: true})
		v = &attestation.Statement{
			Predicate: &attestation.CosignPredicate{
				Data: &cyclonedx.BOM{BOM: bom},
			},
		}
		decoder = json.NewDecoder(f)
	case FormatAttestSPDXJSON:
		// dsse envelope
		//   => in-toto attestation
		//     => SPDX JSON
		bom = core.NewBOM(core.Options{})
		v = &attestation.Statement{
			Predicate: &spdxv2.SPDX{BOM: bom},
		}
		decoder = json.NewDecoder(f)
	case FormatAttestSPDX3JSON:
		// dsse envelope
		//   => in-toto attestation
		//     => SPDX 3.0 JSON
		bom = core.NewBOM(core.Options{})
		v = &attestation.Statement{
			Predicate: &spdxv3.SPDX{BOM: bom},
		}
		decoder = json.NewDecoder(f)
	case FormatSigstoreBundleCycloneDXJSON:
		// Sigstore bundle
		//   => dsse envelope
		//     => in-toto attestation
		//       => CycloneDX JSON
		bom = core.NewBOM(core.Options{GenerateBOMRef: true})
		v = &attestation.SigstoreBundle{
			DSSEEnvelope: attestation.Statement{
				Predicate: &cyclonedx.BOM{BOM: bom},
			},
		}
		decoder = json.NewDecoder(f)
	case FormatSigstoreBundleSPDXJSON:
		// Sigstore bundle
		//   => dsse envelope
		//     => in-toto attestation
		//       => SPDX JSON
		bom = core.NewBOM(core.Options{})
		v = &attestation.SigstoreBundle{
			DSSEEnvelope: attestation.Statement{
				Predicate: &spdxv2.SPDX{BOM: bom},
			},
		}
		decoder = json.NewDecoder(f)
	case FormatSigstoreBundleSPDX3JSON:
		// Sigstore bundle
		//   => dsse envelope
		//     => in-toto attestation
		//       => SPDX 3.0 JSON
		bom = core.NewBOM(core.Options{})
		v = &attestation.SigstoreBundle{
			DSSEEnvelope: attestation.Statement{
				Predicate: &spdxv3.SPDX{BOM: bom},
			},
		}
		decoder = json.NewDecoder(f)
	case FormatSPDXJSON:
		bom = core.NewBOM(core.Options{})
		v = &spdxv2.SPDX{BOM: bom}
		decoder = json.NewDecoder(f)
	case FormatSPDX3JSON:
		bom = core.NewBOM(core.Options{})
		v = &spdxv3.SPDX{BOM: bom}
		decoder = json.NewDecoder(f)
	case FormatSPDXTV:
		bom = core.NewBOM(core.Options{})
		v = &spdxv2.SPDX{BOM: bom}
		decoder = spdxv2.NewTVDecoder(f)
	default:
		return types.SBOM{}, xerrors.Errorf("%s scanning is not yet supported", format)

	}

	// Decode a file content into core.BOM
	if err := decoder.Decode(v); err != nil {
		return types.SBOM{}, xerrors.Errorf("failed to decode: %w", err)
	}

	var sbom types.SBOM
	if err := sbomio.NewDecoder(bom).Decode(ctx, &sbom); err != nil {
		return types.SBOM{}, xerrors.Errorf("failed to decode: %w", err)
	}

	return sbom, nil
}
