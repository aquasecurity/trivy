package x509

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
		{
			// crypto/x509 does not decode RSASSA-PSS, and its key is an RSAPublicKey.
			name: "RSASSA-PSS",
			oid:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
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
	p, q, g := big.NewInt(23), big.NewInt(11), big.NewInt(2)
	dsaX := marshalDER(t, big.NewInt(3))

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
		{
			name:       "DSA key without parameters",
			oid:        oidDSA,
			privateKey: dsaX,
		},
		{
			name: "DSA key with an element after g",
			oid:  oidDSA,
			parameters: asn1.RawValue{
				FullBytes: marshalDER(t, struct{ P, Q, G, Extra *big.Int }{p, q, g, big.NewInt(1)}),
			},
			privateKey: dsaX,
		},
		{
			name:       "DSA key with zero p",
			oid:        oidDSA,
			parameters: dsaParameters(t, big.NewInt(0), q, g),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with negative p",
			oid:        oidDSA,
			parameters: dsaParameters(t, big.NewInt(-23), q, g),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with zero q",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, big.NewInt(0), g),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with negative q",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, big.NewInt(-11), g),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with zero g",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, big.NewInt(0)),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with negative g",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, big.NewInt(-2)),
			privateKey: dsaX,
		},
		{
			name:       "DSA key with negative x",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, g),
			privateKey: marshalDER(t, big.NewInt(-1)),
		},
		{
			name:       "DSA key with zero x",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, g),
			privateKey: marshalDER(t, big.NewInt(0)),
		},
		{
			name:       "DSA key with x equal to q",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, g),
			privateKey: marshalDER(t, q),
		},
		{
			name:       "DSA key with x greater than q",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, g),
			privateKey: marshalDER(t, big.NewInt(12)),
		},
		{
			name:       "DSA key with an element after x",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, q, g),
			privateKey: append(marshalDER(t, big.NewInt(3)), asn1.NullBytes...),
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
	p, q, g := big.NewInt(23), big.NewInt(11), big.NewInt(2)

	tests := []struct {
		name       string
		oid        asn1.ObjectIdentifier
		parameters asn1.RawValue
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
		{
			name:       "DSA key with p longer than 15360 bits",
			oid:        oidDSA,
			parameters: dsaParameters(t, new(big.Int).Lsh(big.NewInt(1), 15360), q, g),
			privateKey: marshalDER(t, big.NewInt(3)),
		},
		{
			name:       "DSA key with q longer than 512 bits",
			oid:        oidDSA,
			parameters: dsaParameters(t, p, new(big.Int).Lsh(big.NewInt(1), 512), g),
			privateKey: marshalDER(t, big.NewInt(3)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := pkcs8PrivateKeyObject(pkcs8KeyDER(t, tt.oid, tt.parameters, tt.privateKey))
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

func dsaParameters(t *testing.T, p, q, g *big.Int) asn1.RawValue {
	t.Helper()

	return asn1.RawValue{FullBytes: marshalDER(t, struct{ P, Q, G *big.Int }{p, q, g})}
}

type testCertAux struct {
	Trust  []asn1.ObjectIdentifier    `asn1:"optional"`
	Reject []asn1.ObjectIdentifier    `asn1:"optional,tag:0"`
	Alias  string                     `asn1:"optional,utf8"`
	KeyID  []byte                     `asn1:"optional"`
	Other  []pkix.AlgorithmIdentifier `asn1:"optional,tag:1"`
}

func TestTrustedCertificateObject(t *testing.T) {
	certDER := selfSignedEd25519CertDER(t)
	oidServerAuth := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidEmailProtection := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	oidSHA256 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}

	tests := []struct {
		name string
		aux  []byte
	}{
		{
			name: "without aux",
		},
		{
			name: "empty aux sequence",
			aux:  marshalDER(t, testCertAux{}),
		},
		{
			name: "trust only",
			aux:  marshalDER(t, testCertAux{Trust: []asn1.ObjectIdentifier{oidServerAuth}}),
		},
		{
			name: "reject only",
			aux:  marshalDER(t, testCertAux{Reject: []asn1.ObjectIdentifier{oidEmailProtection}}),
		},
		{
			name: "alias only",
			aux:  marshalDER(t, testCertAux{Alias: "Example Root CA"}),
		},
		{
			name: "keyid only",
			aux:  marshalDER(t, testCertAux{KeyID: []byte{0x01, 0x02, 0x03, 0x04}}),
		},
		{
			name: "other only",
			aux: marshalDER(t, testCertAux{
				Other: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}},
			}),
		},
		{
			name: "all aux fields",
			aux: marshalDER(t, testCertAux{
				Trust:  []asn1.ObjectIdentifier{oidServerAuth},
				Reject: []asn1.ObjectIdentifier{oidEmailProtection},
				Alias:  "Example Root CA",
				KeyID:  []byte{0xde, 0xad, 0xbe, 0xef},
				Other:  []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256}},
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der := append(bytes.Clone(certDER), tt.aux...)
			obj, err := trustedCertificateObject(der)
			require.NoError(t, err)
			assert.Equal(t, objectCertificate, obj.kind)
			assert.Equal(t, certDER, obj.certificate.Raw)
		})
	}
}

func TestTrustedCertificateObjectMalformed(t *testing.T) {
	certDER := selfSignedEd25519CertDER(t)
	validAux := marshalDER(t, testCertAux{
		Trust: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}},
		Alias: "Example Root CA",
	})
	nonCertSequence := marshalDER(t, struct{ Value int }{Value: 1})

	tests := []struct {
		name string
		der  []byte
	}{
		{
			name: "empty input",
			der:  nil,
		},
		{
			name: "truncated certificate sequence",
			der:  []byte{0x30, 0x80},
		},
		{
			name: "leading non-sequence",
			der:  asn1.NullBytes,
		},
		{
			name: "non-certificate sequence with valid aux",
			der:  append(bytes.Clone(nonCertSequence), validAux...),
		},
		{
			name: "trailing non-sequence after certificate",
			der:  append(bytes.Clone(certDER), asn1.NullBytes...),
		},
		{
			name: "trailing byte after aux",
			der:  append(append(bytes.Clone(certDER), validAux...), 0x00),
		},
		{
			name: "aux with unknown trailing element",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				Alias string `asn1:"utf8"`
				Extra int
			}{Alias: "Example", Extra: 1})...),
		},
		{
			name: "aux with non-OID in trust",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				Trust []int
			}{Trust: []int{1}})...),
		},
		{
			name: "aux with non-OID in reject",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				Reject []int `asn1:"tag:0"`
			}{Reject: []int{1}})...),
		},
		{
			name: "aux with PrintableString alias instead of UTF8String",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				Alias string
			}{Alias: "Example"})...),
		},
		{
			name: "aux with invalid UTF-8 in alias",
			der:  append(bytes.Clone(certDER), 0x30, 0x03, 0x0c, 0x01, 0xff),
		},
		{
			name: "aux with out-of-order fields",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				KeyID []byte
				Alias string `asn1:"utf8"`
			}{KeyID: []byte{1, 2}, Alias: "Example"})...),
		},
		{
			name: "aux with malformed other field",
			der: append(bytes.Clone(certDER), marshalDER(t, struct {
				Other []int `asn1:"tag:1"`
			}{Other: []int{1}})...),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := trustedCertificateObject(tt.der)
			require.ErrorIs(t, err, errMalformedCrypto)
		})
	}
}

func selfSignedEd25519CertDER(t *testing.T) []byte {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &stdx509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "trusted.test"},
		NotBefore:    time.Unix(1, 0),
		NotAfter:     time.Unix(2, 0),
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, pub, priv)
	require.NoError(t, err)
	return der
}
