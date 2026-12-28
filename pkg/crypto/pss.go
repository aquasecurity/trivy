package crypto

import (
	"bytes"
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	cryptobyteasn1 "golang.org/x/crypto/cryptobyte/asn1"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

const (
	// pssDefaultHash is the hash RSASSA-PSS-params default to, for the message and for MGF1.
	pssDefaultHash = "SHA-1"
	// pssDefaultSaltLength is the salt length in bytes RSASSA-PSS-params default to.
	pssDefaultSaltLength = 20
	// pssTrailerField is the only trailer field RFC 4055 allows, which stands for the byte 0xBC.
	pssTrailerField = 1
)

// oidMGF1 identifies MGF1, the only mask generation function RFC 8017 defines.
// See https://www.rfc-editor.org/rfc/rfc8017#appendix-B.2.1
var oidMGF1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}

// pssHashes names the hashes of RSASSA-PSS parameters after the SHA-1, SHA-2 and SHA-3
// families of the CycloneDX cryptography vocabulary. RFC 4055 section 2.1 lists SHA-1 and four
// SHA-2 hashes, and the others share the NIST arc of hash algorithms.
// See https://www.rfc-editor.org/rfc/rfc4055#section-2.1
// See https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
var pssHashes = map[string]string{
	"1.3.14.3.2.26":           "SHA-1",
	"2.16.840.1.101.3.4.2.4":  "SHA-224",
	"2.16.840.1.101.3.4.2.1":  "SHA-256",
	"2.16.840.1.101.3.4.2.2":  "SHA-384",
	"2.16.840.1.101.3.4.2.3":  "SHA-512",
	"2.16.840.1.101.3.4.2.5":  "SHA-512/224",
	"2.16.840.1.101.3.4.2.6":  "SHA-512/256",
	"2.16.840.1.101.3.4.2.7":  "SHA3-224",
	"2.16.840.1.101.3.4.2.8":  "SHA3-256",
	"2.16.840.1.101.3.4.2.9":  "SHA3-384",
	"2.16.840.1.101.3.4.2.10": "SHA3-512",
}

// parsePSSParameters reads RSASSA-PSS-params as RFC 4055 section 3.1 defines them. An absent
// field takes its default, which is SHA-1, MGF1 with SHA-1, a salt of 20 bytes and the trailer
// field 1, and a field that holds its default is read the same way. A hash outside pssHashes,
// a mask other than MGF1 and another trailer field are not supported. It returns nil when the
// parameters are absent, malformed or not supported.
// See https://www.rfc-editor.org/rfc/rfc4055#section-3.1
func parsePSSParameters(der []byte) *ftypes.CryptoPSSParameters {
	input := cryptobyte.String(der)
	var params cryptobyte.String
	if !input.ReadASN1(&params, cryptobyteasn1.SEQUENCE) || !input.Empty() {
		return nil
	}

	pss := &ftypes.CryptoPSSParameters{
		Hash:       pssDefaultHash,
		MGF1Hash:   pssDefaultHash,
		SaltLength: pssDefaultSaltLength,
	}

	var hashAlgorithm cryptobyte.String
	var present bool
	if !params.ReadOptionalASN1(&hashAlgorithm, &present, cryptobyteasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil
	}
	if present {
		hash, ok := readHashAlgorithm(hashAlgorithm)
		if !ok {
			return nil
		}
		pss.Hash = hash
	}

	var maskGenAlgorithm cryptobyte.String
	if !params.ReadOptionalASN1(&maskGenAlgorithm, &present, cryptobyteasn1.Tag(1).Constructed().ContextSpecific()) {
		return nil
	}
	if present {
		hash, ok := readMaskGenAlgorithm(maskGenAlgorithm)
		if !ok {
			return nil
		}
		pss.MGF1Hash = hash
	}

	if !params.ReadOptionalASN1Integer(&pss.SaltLength, cryptobyteasn1.Tag(2).Constructed().ContextSpecific(), pssDefaultSaltLength) ||
		pss.SaltLength < 0 {
		return nil
	}

	var trailerField int
	if !params.ReadOptionalASN1Integer(&trailerField, cryptobyteasn1.Tag(3).Constructed().ContextSpecific(), pssTrailerField) ||
		trailerField != pssTrailerField {
		return nil
	}

	// The fields are read in the order RFC 4055 defines, so a field out of order is left here.
	if !params.Empty() {
		return nil
	}
	return pss
}

// readMaskGenAlgorithm reads the MGF1 AlgorithmIdentifier that fills der and names the hash
// of MGF1.
func readMaskGenAlgorithm(der cryptobyte.String) (string, bool) {
	oid, parameters, ok := readAlgorithmIdentifier(der)
	if !ok || !oid.Equal(oidMGF1) {
		return "", false
	}
	return readHashAlgorithm(parameters)
}

// readHashAlgorithm reads the hash AlgorithmIdentifier that fills der and names the hash. The
// parameters are NULL or absent, which RFC 4055 section 2.1 treats as equal.
// See https://www.rfc-editor.org/rfc/rfc4055#section-2.1
func readHashAlgorithm(der cryptobyte.String) (string, bool) {
	oid, parameters, ok := readAlgorithmIdentifier(der)
	if !ok || (!parameters.Empty() && !bytes.Equal(parameters, asn1.NullBytes)) {
		return "", false
	}
	name, ok := pssHashes[oid.String()]
	return name, ok
}

// readAlgorithmIdentifier reads the AlgorithmIdentifier that fills der and returns its OID and
// the DER of its parameters, which is empty when they are absent.
func readAlgorithmIdentifier(der cryptobyte.String) (asn1.ObjectIdentifier, cryptobyte.String, bool) {
	var algorithm cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !der.ReadASN1(&algorithm, cryptobyteasn1.SEQUENCE) || !der.Empty() ||
		!algorithm.ReadASN1ObjectIdentifier(&oid) {
		return nil, nil, false
	}
	return oid, algorithm, true
}
