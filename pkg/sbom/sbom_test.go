package sbom_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/sbom"
)

// Test data constants for SBOM format detection and decoding.
// Each constant contains base64-encoded in-toto statement in the payload field.
const (
	// SPDX attestation (DSSE envelope)
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"test","dataLicense":"CC0-1.0","documentNamespace":"http://example.invalid/test","creationInfo":{"creators":["Tool: test"],"created":"2025-01-01T00:00:00Z"},"packages":[]}}
	spdxAttestation = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IlNQRFhJRCI6IlNQRFhSZWYtRE9DVU1FTlQiLCJzcGR4VmVyc2lvbiI6IlNQRFgtMi4zIiwibmFtZSI6InRlc3QiLCJkYXRhTGljZW5zZSI6IkNDMC0xLjAiLCJkb2N1bWVudE5hbWVzcGFjZSI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6eyJjcmVhdG9ycyI6WyJUb29sOiB0ZXN0Il0sImNyZWF0ZWQiOiIyMDI1LTAxLTAxVDAwOjAwOjAwWiJ9LCJwYWNrYWdlcyI6W119fQ==",
		"signatures": []
	}`

	// SPDX attestation with invalid SPDXID
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"InvalidID","spdxVersion":"SPDX-2.3","name":"test"}}
	spdxAttestationInvalidID = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IlNQRFhJRCI6IkludmFsaWRJRCIsInNwZHhWZXJzaW9uIjoiU1BEWC0yLjMiLCJuYW1lIjoidGVzdCJ9fQ==",
		"signatures": []
	}`

	// SPDX attestation with invalid predicate (string instead of object)
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":"invalid"}
	spdxAttestationInvalidPredicate = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjoiaW52YWxpZCJ9",
		"signatures": []
	}`

	// CycloneDX attestation (DSSE envelope)
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://cyclonedx.org/bom","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"bomFormat":"CycloneDX","specVersion":"1.4","version":1}}
	cycloneDXAttestation = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2N5Y2xvbmVkeC5vcmcvYm9tIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7ImJvbUZvcm1hdCI6IkN5Y2xvbmVEWCIsInNwZWNWZXJzaW9uIjoiMS40IiwidmVyc2lvbiI6MX19",
		"signatures": []
	}`

	// Sigstore bundle with CycloneDX SBOM
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://cyclonedx.org/bom","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"bomFormat":"CycloneDX","specVersion":"1.4","version":1}}
	sigstoreBundleCycloneDX = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2N5Y2xvbmVkeC5vcmcvYm9tIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7ImJvbUZvcm1hdCI6IkN5Y2xvbmVEWCIsInNwZWNWZXJzaW9uIjoiMS40IiwidmVyc2lvbiI6MX19",
			"signatures": []
		}
	}`

	// Sigstore bundle with SPDX SBOM
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"test","dataLicense":"CC0-1.0","documentNamespace":"http://example.invalid/test","creationInfo":{"creators":["Tool: test"],"created":"2025-01-01T00:00:00Z"},"packages":[]}}
	sigstoreBundleSPDX = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IlNQRFhJRCI6IlNQRFhSZWYtRE9DVU1FTlQiLCJzcGR4VmVyc2lvbiI6IlNQRFgtMi4zIiwibmFtZSI6InRlc3QiLCJkYXRhTGljZW5zZSI6IkNDMC0xLjAiLCJkb2N1bWVudE5hbWVzcGFjZSI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6eyJjcmVhdG9ycyI6WyJUb29sOiB0ZXN0Il0sImNyZWF0ZWQiOiIyMDI1LTAxLTAxVDAwOjAwOjAwWiJ9LCJwYWNrYWdlcyI6W119fQ==",
			"signatures": []
		}
	}`

	// Sigstore bundle with unsupported media type version
	sigstoreBundleUnsupportedVersion = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.4+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL2N5Y2xvbmVkeC5vcmcvYm9tIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7ImJvbUZvcm1hdCI6IkN5Y2xvbmVEWCIsInNwZWNWZXJzaW9uIjoiMS40IiwidmVyc2lvbiI6MX19",
			"signatures": []
		}
	}`

	// SPDX 2.3 attestation with the versioned predicate type
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v2.3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"test","dataLicense":"CC0-1.0","documentNamespace":"http://example.invalid/test","creationInfo":{"creators":["Tool: test"],"created":"2025-01-01T00:00:00Z"},"packages":[]}}
	spdxV23Attestation = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YyLjMiLCJzdWJqZWN0IjpbeyJuYW1lIjoidGVzdCIsImRpZ2VzdCI6eyJzaGEyNTYiOiJhYmMxMjMifX1dLCJwcmVkaWNhdGUiOnsiU1BEWElEIjoiU1BEWFJlZi1ET0NVTUVOVCIsInNwZHhWZXJzaW9uIjoiU1BEWC0yLjMiLCJuYW1lIjoidGVzdCIsImRhdGFMaWNlbnNlIjoiQ0MwLTEuMCIsImRvY3VtZW50TmFtZXNwYWNlIjoiaHR0cDovL2V4YW1wbGUuaW52YWxpZC90ZXN0IiwiY3JlYXRpb25JbmZvIjp7ImNyZWF0b3JzIjpbIlRvb2w6IHRlc3QiXSwiY3JlYXRlZCI6IjIwMjUtMDEtMDFUMDA6MDA6MDBaIn0sInBhY2thZ2VzIjpbXX19",
		"signatures": []
	}`

	// SPDX 3.0 attestation with the versioned predicate type
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:creationinfo","specVersion":"3.0.1","created":"2026-01-01T00:00:00Z","createdBy":[]},{"type":"SpdxDocument","spdxId":"http://example.invalid/test","creationInfo":"_:creationinfo"}]}}
	spdx3Attestation = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YzIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IkBjb250ZXh0IjoiaHR0cHM6Ly9zcGR4Lm9yZy9yZGYvMy4wLjEvc3BkeC1jb250ZXh0Lmpzb25sZCIsIkBncmFwaCI6W3sidHlwZSI6IkNyZWF0aW9uSW5mbyIsIkBpZCI6Il86Y3JlYXRpb25pbmZvIiwic3BlY1ZlcnNpb24iOiIzLjAuMSIsImNyZWF0ZWQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImNyZWF0ZWRCeSI6W119LHsidHlwZSI6IlNwZHhEb2N1bWVudCIsInNwZHhJZCI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6Il86Y3JlYXRpb25pbmZvIn1dfX0=",
		"signatures": []
	}`

	// SPDX 3.0 attestation with the unversioned predicate type, e.g. "cosign attest --type spdxjson"
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:creationinfo","specVersion":"3.0.1","created":"2026-01-01T00:00:00Z","createdBy":[]},{"type":"SpdxDocument","spdxId":"http://example.invalid/test","creationInfo":"_:creationinfo"}]}}
	spdx3AttestationUnversioned = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IkBjb250ZXh0IjoiaHR0cHM6Ly9zcGR4Lm9yZy9yZGYvMy4wLjEvc3BkeC1jb250ZXh0Lmpzb25sZCIsIkBncmFwaCI6W3sidHlwZSI6IkNyZWF0aW9uSW5mbyIsIkBpZCI6Il86Y3JlYXRpb25pbmZvIiwic3BlY1ZlcnNpb24iOiIzLjAuMSIsImNyZWF0ZWQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImNyZWF0ZWRCeSI6W119LHsidHlwZSI6IlNwZHhEb2N1bWVudCIsInNwZHhJZCI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6Il86Y3JlYXRpb25pbmZvIn1dfX0=",
		"signatures": []
	}`

	// SPDX attestation with an SPDX predicate type and an unknown document
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"unknown":"format"}}
	spdxAttestationUnknownDocument = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YzIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7InVua25vd24iOiJmb3JtYXQifX0=",
		"signatures": []
	}`

	// Sigstore bundle with SPDX 3.0 SBOM
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:creationinfo","specVersion":"3.0.1","created":"2026-01-01T00:00:00Z","createdBy":[]},{"type":"SpdxDocument","spdxId":"http://example.invalid/test","creationInfo":"_:creationinfo"}]}}
	sigstoreBundleSPDX3 = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YzIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IkBjb250ZXh0IjoiaHR0cHM6Ly9zcGR4Lm9yZy9yZGYvMy4wLjEvc3BkeC1jb250ZXh0Lmpzb25sZCIsIkBncmFwaCI6W3sidHlwZSI6IkNyZWF0aW9uSW5mbyIsIkBpZCI6Il86Y3JlYXRpb25pbmZvIiwic3BlY1ZlcnNpb24iOiIzLjAuMSIsImNyZWF0ZWQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImNyZWF0ZWRCeSI6W119LHsidHlwZSI6IlNwZHhEb2N1bWVudCIsInNwZHhJZCI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6Il86Y3JlYXRpb25pbmZvIn1dfX0=",
			"signatures": []
		}
	}`

	// Sigstore bundle with SPDX 3.0 SBOM and the unversioned predicate type
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","@id":"_:creationinfo","specVersion":"3.0.1","created":"2026-01-01T00:00:00Z","createdBy":[]},{"type":"SpdxDocument","spdxId":"http://example.invalid/test","creationInfo":"_:creationinfo"}]}}
	sigstoreBundleSPDX3Unversioned = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IkBjb250ZXh0IjoiaHR0cHM6Ly9zcGR4Lm9yZy9yZGYvMy4wLjEvc3BkeC1jb250ZXh0Lmpzb25sZCIsIkBncmFwaCI6W3sidHlwZSI6IkNyZWF0aW9uSW5mbyIsIkBpZCI6Il86Y3JlYXRpb25pbmZvIiwic3BlY1ZlcnNpb24iOiIzLjAuMSIsImNyZWF0ZWQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImNyZWF0ZWRCeSI6W119LHsidHlwZSI6IlNwZHhEb2N1bWVudCIsInNwZHhJZCI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6Il86Y3JlYXRpb25pbmZvIn1dfX0=",
			"signatures": []
		}
	}`

	// Sigstore bundle with an SPDX predicate type and an unknown document
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"unknown":"format"}}
	sigstoreBundleSPDXUnknownDocument = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7InVua25vd24iOiJmb3JtYXQifX0=",
			"signatures": []
		}
	}`

	// Sigstore bundle with SPDX 2.3 SBOM and the versioned predicate type
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v2.3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"test","dataLicense":"CC0-1.0","documentNamespace":"http://example.invalid/test","creationInfo":{"creators":["Tool: test"],"created":"2025-01-01T00:00:00Z"},"packages":[]}}
	sigstoreBundleSPDXV23 = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YyLjMiLCJzdWJqZWN0IjpbeyJuYW1lIjoidGVzdCIsImRpZ2VzdCI6eyJzaGEyNTYiOiJhYmMxMjMifX1dLCJwcmVkaWNhdGUiOnsiU1BEWElEIjoiU1BEWFJlZi1ET0NVTUVOVCIsInNwZHhWZXJzaW9uIjoiU1BEWC0yLjMiLCJuYW1lIjoidGVzdCIsImRhdGFMaWNlbnNlIjoiQ0MwLTEuMCIsImRvY3VtZW50TmFtZXNwYWNlIjoiaHR0cDovL2V4YW1wbGUuaW52YWxpZC90ZXN0IiwiY3JlYXRpb25JbmZvIjp7ImNyZWF0b3JzIjpbIlRvb2w6IHRlc3QiXSwiY3JlYXRlZCI6IjIwMjUtMDEtMDFUMDA6MDA6MDBaIn0sInBhY2thZ2VzIjpbXX19",
			"signatures": []
		}
	}`

	// Sigstore bundle with an SPDX predicate type and an invalid predicate (string instead of object)
	// dsseEnvelope.payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":"invalid"}
	sigstoreBundleSPDXInvalidPredicate = `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": {
			"payloadType": "application/vnd.in-toto+json",
			"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50Iiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjoiaW52YWxpZCJ9",
			"signatures": []
		}
	}`

	// SPDX attestation with the SPDX 3.0 predicate type and an SPDX 2.3 document; the version is taken from the document
	// payload decoded: {"_type":"https://in-toto.io/Statement/v0.1","predicateType":"https://spdx.dev/Document/v3","subject":[{"name":"test","digest":{"sha256":"abc123"}}],"predicate":{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","name":"test","dataLicense":"CC0-1.0","documentNamespace":"http://example.invalid/test","creationInfo":{"creators":["Tool: test"],"created":"2025-01-01T00:00:00Z"},"packages":[]}}
	spdxAttestationV3PredicateWithSPDX23 = `{
		"payloadType": "application/vnd.in-toto+json",
		"payload": "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInByZWRpY2F0ZVR5cGUiOiJodHRwczovL3NwZHguZGV2L0RvY3VtZW50L3YzIiwic3ViamVjdCI6W3sibmFtZSI6InRlc3QiLCJkaWdlc3QiOnsic2hhMjU2IjoiYWJjMTIzIn19XSwicHJlZGljYXRlIjp7IlNQRFhJRCI6IlNQRFhSZWYtRE9DVU1FTlQiLCJzcGR4VmVyc2lvbiI6IlNQRFgtMi4zIiwibmFtZSI6InRlc3QiLCJkYXRhTGljZW5zZSI6IkNDMC0xLjAiLCJkb2N1bWVudE5hbWVzcGFjZSI6Imh0dHA6Ly9leGFtcGxlLmludmFsaWQvdGVzdCIsImNyZWF0aW9uSW5mbyI6eyJjcmVhdG9ycyI6WyJUb29sOiB0ZXN0Il0sImNyZWF0ZWQiOiIyMDI1LTAxLTAxVDAwOjAwOjAwWiJ9LCJwYWNrYWdlcyI6W119fQ==",
		"signatures": []
	}`
)

func TestDetectFormat(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  sbom.Format
	}{
		{
			name:  "SPDX attestation",
			input: spdxAttestation,
			want:  sbom.FormatAttestSPDXJSON,
		},
		{
			name:  "SPDX attestation with invalid SPDXID",
			input: spdxAttestationInvalidID,
			want:  sbom.FormatUnknown,
		},
		{
			name:  "SPDX 2.3 attestation with the versioned predicate type",
			input: spdxV23Attestation,
			want:  sbom.FormatAttestSPDXJSON,
		},
		{
			name:  "SPDX 3.0 attestation",
			input: spdx3Attestation,
			want:  sbom.FormatAttestSPDX3JSON,
		},
		{
			name:  "SPDX 3.0 attestation with the unversioned predicate type",
			input: spdx3AttestationUnversioned,
			want:  sbom.FormatAttestSPDX3JSON,
		},
		{
			name:  "SPDX attestation with the SPDX 3.0 predicate type and an SPDX 2.3 document",
			input: spdxAttestationV3PredicateWithSPDX23,
			want:  sbom.FormatAttestSPDXJSON,
		},
		{
			name:  "SPDX attestation with an unknown document",
			input: spdxAttestationUnknownDocument,
			want:  sbom.FormatUnknown,
		},
		{
			name:  "CycloneDX attestation",
			input: cycloneDXAttestation,
			want:  sbom.FormatAttestCycloneDXJSON,
		},
		{
			name: "SPDX JSON",
			input: `{
				"SPDXID": "SPDXRef-DOCUMENT",
				"spdxVersion": "SPDX-2.3",
				"name": "test"
			}`,
			want: sbom.FormatSPDXJSON,
		},
		{
			name: "SPDX 3.0.1 JSON",
			input: `{
				"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
				"@graph": []
			}`,
			want: sbom.FormatSPDX3JSON,
		},
		{
			name: "SPDX 3.0.0 JSON",
			input: `{
				"@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld",
				"@graph": []
			}`,
			want: sbom.FormatSPDX3JSON,
		},
		{
			name: "SPDX 3.0 JSON with an array in the context",
			input: `{
				"@context": [
					"https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
					{"ex": "https://example.com/"}
				],
				"@graph": []
			}`,
			want: sbom.FormatUnknown,
		},
		{
			name: "SPDX 3.1 JSON",
			input: `{
				"@context": "https://spdx.org/rdf/3.1/spdx-context.jsonld",
				"@graph": []
			}`,
			want: sbom.FormatUnknown,
		},
		{
			name: "JSON-LD with another context",
			input: `{
				"@context": "https://schema.org",
				"@graph": []
			}`,
			want: sbom.FormatUnknown,
		},
		{
			name: "CycloneDX JSON",
			input: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.4"
			}`,
			want: sbom.FormatCycloneDXJSON,
		},
		{
			name: "Unknown format",
			input: `{
				"unknown": "format"
			}`,
			want: sbom.FormatUnknown,
		},
		{
			name:  "Sigstore bundle with CycloneDX",
			input: sigstoreBundleCycloneDX,
			want:  sbom.FormatSigstoreBundleCycloneDXJSON,
		},
		{
			name:  "Sigstore bundle with SPDX",
			input: sigstoreBundleSPDX,
			want:  sbom.FormatSigstoreBundleSPDXJSON,
		},
		{
			name:  "Sigstore bundle with SPDX 2.3 and the versioned predicate type",
			input: sigstoreBundleSPDXV23,
			want:  sbom.FormatSigstoreBundleSPDXJSON,
		},
		{
			name:  "Sigstore bundle with SPDX 3.0",
			input: sigstoreBundleSPDX3,
			want:  sbom.FormatSigstoreBundleSPDX3JSON,
		},
		{
			name:  "Sigstore bundle with SPDX 3.0 and the unversioned predicate type",
			input: sigstoreBundleSPDX3Unversioned,
			want:  sbom.FormatSigstoreBundleSPDX3JSON,
		},
		{
			name:  "Sigstore bundle with an unknown SPDX document",
			input: sigstoreBundleSPDXUnknownDocument,
			want:  sbom.FormatUnknown,
		},
		{
			name:  "Sigstore bundle with an invalid SPDX predicate",
			input: sigstoreBundleSPDXInvalidPredicate,
			want:  sbom.FormatUnknown,
		},
		{
			name:  "Sigstore bundle with unsupported version",
			input: sigstoreBundleUnsupportedVersion,
			want:  sbom.FormatUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.input)
			got, err := sbom.DetectFormat(r)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		format  sbom.Format
		wantErr bool
	}{
		{
			name:    "SPDX attestation",
			input:   spdxAttestation,
			format:  sbom.FormatAttestSPDXJSON,
			wantErr: false,
		},
		{
			name:    "SPDX attestation with invalid predicate",
			input:   spdxAttestationInvalidPredicate,
			format:  sbom.FormatAttestSPDXJSON,
			wantErr: true,
		},
		{
			name:    "CycloneDX attestation",
			input:   cycloneDXAttestation,
			format:  sbom.FormatAttestCycloneDXJSON,
			wantErr: false,
		},
		{
			name:    "Sigstore bundle with CycloneDX",
			input:   sigstoreBundleCycloneDX,
			format:  sbom.FormatSigstoreBundleCycloneDXJSON,
			wantErr: false,
		},
		{
			name:    "Sigstore bundle with SPDX",
			input:   sigstoreBundleSPDX,
			format:  sbom.FormatSigstoreBundleSPDXJSON,
			wantErr: false,
		},
		{
			name:    "SPDX 3.0 attestation",
			input:   spdx3Attestation,
			format:  sbom.FormatAttestSPDX3JSON,
			wantErr: false,
		},
		{
			name:    "Sigstore bundle with SPDX 3.0",
			input:   sigstoreBundleSPDX3,
			format:  sbom.FormatSigstoreBundleSPDX3JSON,
			wantErr: false,
		},
		{
			name: "SPDX 3.0 JSON",
			input: `{
				"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
				"@graph": [
					{
						"type": "SpdxDocument",
						"spdxId": "https://example.com/spdxdocs/test",
						"creationInfo": "_:creationinfo"
					},
					{
						"type": "CreationInfo",
						"@id": "_:creationinfo",
						"specVersion": "3.0.1",
						"created": "2026-09-28T10:00:00Z",
						"createdBy": []
					}
				]
			}`,
			format:  sbom.FormatSPDX3JSON,
			wantErr: false,
		},
		{
			name: "SPDX 3.0 JSON without a document",
			input: `{
				"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
				"@graph": []
			}`,
			format:  sbom.FormatSPDX3JSON,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.input)
			_, err := sbom.Decode(t.Context(), r, tt.format)

			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestIsSPDXJSON(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{
			name: "Valid SPDX JSON",
			input: `{
				"SPDXID": "SPDXRef-DOCUMENT",
				"spdxVersion": "SPDX-2.3"
			}`,
			want: true,
		},
		{
			name: "Invalid SPDXID",
			input: `{
				"SPDXID": "InvalidID",
				"spdxVersion": "SPDX-2.3"
			}`,
			want: false,
		},
		{
			name: "Not SPDX",
			input: `{
				"bomFormat": "CycloneDX"
			}`,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.input)
			got, err := sbom.IsSPDXJSON(r)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsCycloneDXJSON(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{
			name: "Valid CycloneDX JSON",
			input: `{
				"bomFormat": "CycloneDX",
				"specVersion": "1.4"
			}`,
			want: true,
		},
		{
			name: "Not CycloneDX",
			input: `{
				"SPDXID": "SPDXRef-DOCUMENT"
			}`,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.input)
			got, err := sbom.IsCycloneDXJSON(r)

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
