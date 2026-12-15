package x509

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPublicKeyObjectMalformed covers keys whose public value does not fit their algorithm,
// which are malformed rather than unsupported.
func TestPublicKeyObjectMalformed(t *testing.T) {
	tests := []struct {
		name string
		oid  asn1.ObjectIdentifier
	}{
		{
			// crypto/x509 decodes Ed25519 and rejects the key.
			name: "Ed25519",
			oid:  asn1.ObjectIdentifier{1, 3, 101, 112},
		},
		{
			// crypto/x509 decodes X25519 and rejects the key.
			name: "X25519",
			oid:  asn1.ObjectIdentifier{1, 3, 101, 110},
		},
		{
			// crypto/x509 does not decode Ed448, and its OID fixes the key size.
			name: "Ed448",
			oid:  asn1.ObjectIdentifier{1, 3, 101, 113},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der, err := asn1.Marshal(struct {
				Algorithm        pkix.AlgorithmIdentifier
				SubjectPublicKey asn1.BitString
			}{
				Algorithm:        pkix.AlgorithmIdentifier{Algorithm: tt.oid},
				SubjectPublicKey: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
			})
			require.NoError(t, err)

			_, err = publicKeyObject(der)
			require.ErrorIs(t, err, errMalformedCrypto)
		})
	}
}

var (
	oidSLHDSASHA2128s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	oidMLKEM768       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLDSA44        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidX448           = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd448          = asn1.ObjectIdentifier{1, 3, 101, 113}
)

func TestPKCS8PrivateKeyObjectMalformed(t *testing.T) {
	tests := []struct {
		name       string
		oid        asn1.ObjectIdentifier
		parameters asn1.RawValue
		privateKey []byte
	}{
		{
			name:       "SLH-DSA key shorter than 4n",
			oid:        oidSLHDSASHA2128s,
			privateKey: make([]byte, 63),
		},
		{
			name:       "SLH-DSA key longer than 4n",
			oid:        oidSLHDSASHA2128s,
			privateKey: make([]byte, 65),
		},
		{
			name:       "ML-KEM key with parameters",
			oid:        oidMLKEM768,
			parameters: asn1.NullRawValue,
			privateKey: seedOnlyKeyDER(t, 64),
		},
		{
			name:       "ML-KEM key with a truncated seed",
			oid:        oidMLKEM768,
			privateKey: seedOnlyKeyDER(t, 63),
		},
		{
			name:       "ML-KEM key with a byte after the seed",
			oid:        oidMLKEM768,
			privateKey: append(seedOnlyKeyDER(t, 64), 0),
		},
		{
			name:       "ML-KEM key with a truncated expanded key",
			oid:        oidMLKEM768,
			privateKey: marshalDER(t, make([]byte, 2399)),
		},
		{
			name:       "ML-KEM key with a truncated expanded key next to the seed",
			oid:        oidMLKEM768,
			privateKey: bothKeyDER(t, 64, 2399),
		},
		{
			name: "ML-KEM key with an element after the expanded key",
			oid:  oidMLKEM768,
			privateKey: marshalDER(t, struct{ Seed, ExpandedKey, Extra []byte }{
				make([]byte, 64), make([]byte, 2400), make([]byte, 1),
			}),
		},
		{
			// FIPS 203 stores H(ek) after ek in the expanded key.
			name:       "ML-KEM key with an expanded key whose hash does not match",
			oid:        oidMLKEM768,
			privateKey: marshalDER(t, make([]byte, 2400)),
		},
		{
			name:       "ML-DSA key with a truncated expanded key",
			oid:        oidMLDSA44,
			privateKey: marshalDER(t, make([]byte, 2559)),
		},
		{
			name:       "ML-DSA key with a truncated seed next to the expanded key",
			oid:        oidMLDSA44,
			privateKey: bothKeyDER(t, 31, 2560),
		},
		{
			name:       "Ed448 key shorter than 57 bytes",
			oid:        oidEd448,
			privateKey: marshalDER(t, make([]byte, 56)),
		},
		{
			name:       "Ed448 key with a byte after the key",
			oid:        oidEd448,
			privateKey: append(marshalDER(t, make([]byte, 57)), 0),
		},
		{
			name:       "Ed448 key without the OCTET STRING",
			oid:        oidEd448,
			privateKey: make([]byte, 57),
		},
		{
			name:       "X448 key longer than 56 bytes",
			oid:        oidX448,
			privateKey: marshalDER(t, make([]byte, 57)),
		},
		{
			name:       "X448 key with parameters",
			oid:        oidX448,
			parameters: asn1.NullRawValue,
			privateKey: marshalDER(t, make([]byte, 56)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := pkcs8PrivateKeyObject(pkcs8KeyDER(t, tt.oid, tt.parameters, tt.privateKey))
			require.ErrorIs(t, err, errMalformedCrypto)
		})
	}
}

func TestPKCS8PrivateKeyObjectUnsupported(t *testing.T) {
	tests := []struct {
		name       string
		oid        asn1.ObjectIdentifier
		privateKey []byte
	}{
		{
			name:       "ML-KEM key with a bare seed",
			oid:        oidMLKEM768,
			privateKey: bytes.Repeat([]byte{1}, 64),
		},
		{
			name:       "ML-KEM key with a bare seed that starts like the seed form",
			oid:        oidMLKEM768,
			privateKey: append([]byte{0x80}, make([]byte, 63)...),
		},
		{
			name:       "ML-DSA key with a bare expanded key that starts like the both form",
			oid:        oidMLDSA44,
			privateKey: append([]byte{0x30}, make([]byte, 2559)...),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := pkcs8PrivateKeyObject(pkcs8KeyDER(t, tt.oid, asn1.RawValue{}, tt.privateKey))
			require.ErrorIs(t, err, errUnsupportedCrypto)
		})
	}
}

func marshalDER(t *testing.T, v any) []byte {
	t.Helper()

	der, err := asn1.Marshal(v)
	require.NoError(t, err)
	return der
}

func pkcs8KeyDER(t *testing.T, oid asn1.ObjectIdentifier, parameters asn1.RawValue, privateKey []byte) []byte {
	t.Helper()

	return marshalDER(t, struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: parameters},
		PrivateKey: privateKey,
	})
}

func seedOnlyKeyDER(t *testing.T, seedSize int) []byte {
	t.Helper()

	return marshalDER(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: make([]byte, seedSize)})
}

func bothKeyDER(t *testing.T, seedSize, expandedSize int) []byte {
	t.Helper()

	return marshalDER(t, struct{ Seed, ExpandedKey []byte }{make([]byte, seedSize), make([]byte, expandedSize)})
}
