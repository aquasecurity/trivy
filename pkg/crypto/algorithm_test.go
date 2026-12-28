package crypto_test

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/crypto"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestDescribeAlgorithm(t *testing.T) {
	tests := []struct {
		name         string
		oid          string
		size         int
		subgroupSize int
		curve        string
		want         ftypes.CryptoAssetInfo
	}{
		{
			// A signature algorithm is described without key parameters, because the key
			// that produced the signature is not the one being described.
			name: "signature algorithm",
			oid:  "1.2.840.113549.1.1.11",
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.2.840.113549.1.1.11",
				},
				Name: "RSA-PKCS1-1.5-SHA-256",
				Algorithm: &ftypes.CryptoAlgorithm{
					Family:    "RSASSA-PKCS1",
					Primitive: ftypes.CryptoPrimitiveSignature,
				},
			},
		},
		{
			// The catalog names the property that tells assets sharing an OID apart, and
			// the value of that property becomes part of the identity.
			name:         "key size parameter",
			oid:          "1.2.840.113549.1.1.1",
			size:         2048,
			subgroupSize: 256, // RSA ignores subgroup size.
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method:     ftypes.CryptoMethodOID,
					Value:      "1.2.840.113549.1.1.1",
					Parameters: "key-size=2048",
				},
				Name: "RSA-2048",
				Algorithm: &ftypes.CryptoAlgorithm{
					Primitive: ftypes.CryptoPrimitiveUnknown,
				},
			},
		},
		{
			name:  "curve parameter",
			oid:   "1.2.840.10045.2.1",
			size:  256,
			curve: "P-256",
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method:     ftypes.CryptoMethodOID,
					Value:      "1.2.840.10045.2.1",
					Parameters: "curve=P-256",
				},
				Name: "EC-P-256",
				Algorithm: &ftypes.CryptoAlgorithm{
					Primitive: ftypes.CryptoPrimitiveUnknown,
				},
			},
		},
		{
			// DSA keys of one L can differ in N, so both become part of the identity.
			name:         "key size and subgroup size parameters",
			oid:          "1.2.840.10040.4.1",
			size:         2048,
			subgroupSize: 256,
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method:     ftypes.CryptoMethodOID,
					Value:      "1.2.840.10040.4.1",
					Parameters: "key-size=2048,subgroup-size=256",
				},
				Name: "DSA-2048",
				Algorithm: &ftypes.CryptoAlgorithm{
					Family:    "DSA",
					Primitive: ftypes.CryptoPrimitiveSignature,
				},
			},
		},
		{
			// A subgroup size refines a key size, so it is dropped without one.
			name:         "subgroup size without key size",
			oid:          "1.2.840.10040.4.1",
			subgroupSize: 256,
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.2.840.10040.4.1",
				},
				Name: "DSA",
				Algorithm: &ftypes.CryptoAlgorithm{
					Family:    "DSA",
					Primitive: ftypes.CryptoPrimitiveSignature,
				},
			},
		},
		{
			name: "X25519",
			oid:  "1.3.101.110",
			size: 256,
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.3.101.110",
				},
				Name: "x25519",
				Algorithm: &ftypes.CryptoAlgorithm{
					Family:    "ECDH",
					Primitive: ftypes.CryptoPrimitiveKeyAgree,
				},
			},
		},
		{
			name: "X448",
			oid:  "1.3.101.111",
			size: 448,
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.3.101.111",
				},
				Name: "x448",
				Algorithm: &ftypes.CryptoAlgorithm{
					Family:    "ECDH",
					Primitive: ftypes.CryptoPrimitiveKeyAgree,
				},
			},
		},
		{
			name: "algorithm outside the catalog",
			oid:  "1.2.156.10197.1.301",
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.2.156.10197.1.301",
				},
				Name: "1.2.156.10197.1.301",
				Algorithm: &ftypes.CryptoAlgorithm{
					Primitive: ftypes.CryptoPrimitiveUnknown,
				},
			},
		},
		{
			// A catalog entry that names a parameter is described without it when the key
			// does not state one, which is what a signature algorithm does.
			name: "missing parameter value",
			oid:  "1.2.840.10045.2.1",
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.2.840.10045.2.1",
				},
				Name: "EC",
				Algorithm: &ftypes.CryptoAlgorithm{
					Primitive: ftypes.CryptoPrimitiveUnknown,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := crypto.DescribeAlgorithm(tt.oid, tt.size, tt.subgroupSize, tt.curve)
			assert.Equal(t, tt.want, got)
			require.NoError(t, got.Validate())
		})
	}
}

func TestDescribeSignatureAlgorithm(t *testing.T) {
	sha1 := hashAlgorithmDER(t, oidSHA1, true)
	sha256 := hashAlgorithmDER(t, oidSHA256, true)
	sha256WithoutNULL := hashAlgorithmDER(t, oidSHA256, false)

	tests := []struct {
		name           string
		algorithm      pkix.AlgorithmIdentifier
		wantName       string
		wantParameters string
	}{
		{
			name: "RSASSA-PSS with SHA-256",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, sha256),
				derExplicit(t, 1, mgf1DER(t, sha256)),
				derExplicit(t, 2, derValue(t, 32)),
			)),
			wantName:       "RSA-PSS-SHA-256-MGF1-SHA-256-32",
			wantParameters: "hash=SHA-256,mgf1-hash=SHA-256,salt-length=32",
		},
		{
			name:           "RSASSA-PSS with empty parameters",
			algorithm:      pssAlgorithm(derSequence(t)),
			wantName:       "RSA-PSS-SHA-1-MGF1-SHA-1-20",
			wantParameters: "hash=SHA-1,mgf1-hash=SHA-1,salt-length=20",
		},
		{
			name: "RSASSA-PSS with the defaults written out",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, sha1),
				derExplicit(t, 1, mgf1DER(t, sha1)),
				derExplicit(t, 2, derValue(t, 20)),
				derExplicit(t, 3, derValue(t, 1)),
			)),
			wantName:       "RSA-PSS-SHA-1-MGF1-SHA-1-20",
			wantParameters: "hash=SHA-1,mgf1-hash=SHA-1,salt-length=20",
		},
		{
			name: "RSASSA-PSS with hashes without NULL parameters",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, sha256WithoutNULL),
				derExplicit(t, 1, mgf1DER(t, sha256WithoutNULL)),
				derExplicit(t, 2, derValue(t, 32)),
			)),
			wantName:       "RSA-PSS-SHA-256-MGF1-SHA-256-32",
			wantParameters: "hash=SHA-256,mgf1-hash=SHA-256,salt-length=32",
		},
		{
			name: "RSASSA-PSS with MGF1 on another hash",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, sha256),
				derExplicit(t, 1, mgf1DER(t, hashAlgorithmDER(t, oidSHA512, true))),
				derExplicit(t, 2, derValue(t, 33)),
			)),
			wantName:       "RSA-PSS-SHA-256-MGF1-SHA-512-33",
			wantParameters: "hash=SHA-256,mgf1-hash=SHA-512,salt-length=33",
		},
		{
			name: "RSASSA-PSS with SHA-512/224",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, hashAlgorithmDER(t, oidSHA512224, true)),
				derExplicit(t, 1, mgf1DER(t, hashAlgorithmDER(t, oidSHA512224, true))),
				derExplicit(t, 2, derValue(t, 28)),
			)),
			wantName:       "RSA-PSS-SHA-512/224-MGF1-SHA-512/224-28",
			wantParameters: "hash=SHA-512/224,mgf1-hash=SHA-512/224,salt-length=28",
		},
		{
			name: "RSASSA-PSS with SHA3-256",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, hashAlgorithmDER(t, oidSHA3256, true)),
				derExplicit(t, 1, mgf1DER(t, hashAlgorithmDER(t, oidSHA3256, true))),
				derExplicit(t, 2, derValue(t, 32)),
			)),
			wantName:       "RSA-PSS-SHA3-256-MGF1-SHA3-256-32",
			wantParameters: "hash=SHA3-256,mgf1-hash=SHA3-256,salt-length=32",
		},
		{
			name: "RSASSA-PSS with an empty salt",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, sha256),
				derExplicit(t, 1, mgf1DER(t, sha256)),
				derExplicit(t, 2, derValue(t, 0)),
			)),
			wantName:       "RSA-PSS-SHA-256-MGF1-SHA-256-0",
			wantParameters: "hash=SHA-256,mgf1-hash=SHA-256,salt-length=0",
		},
		{
			name:      "RSASSA-PSS without parameters",
			algorithm: pssAlgorithm(nil),
			wantName:  "RSA-PSS",
		},
		{
			name:      "RSASSA-PSS with NULL parameters",
			algorithm: pssAlgorithm(asn1.NullBytes),
			wantName:  "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a hash outside the table",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, hashAlgorithmDER(t, oidMD5, true)),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a hash that has parameters other than NULL",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 0, derSequence(t, derValue(t, oidSHA256), derValue(t, 1))),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a mask other than MGF1",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 1, derSequence(t, derValue(t, asn1.ObjectIdentifier{1, 2, 3, 4}), sha256)),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a negative salt length",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 2, derValue(t, -1)),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a trailer field other than 1",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 3, derValue(t, 2)),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with fields out of order",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 1, mgf1DER(t, sha256)),
				derExplicit(t, 0, sha256),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "RSASSA-PSS with a field RFC 4055 does not define",
			algorithm: pssAlgorithm(derSequence(t,
				derExplicit(t, 4, derValue(t, 1)),
			)),
			wantName: "RSA-PSS",
		},
		{
			name: "signature algorithm with NULL parameters",
			algorithm: pkix.AlgorithmIdentifier{
				Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11},
				Parameters: asn1.RawValue{FullBytes: asn1.NullBytes},
			},
			wantName: "RSA-PKCS1-1.5-SHA-256",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := crypto.DescribeSignatureAlgorithm(tt.algorithm)
			assert.Equal(t, tt.algorithm.Algorithm.String(), got.Identity.Value)
			assert.Equal(t, tt.wantParameters, got.Identity.Parameters)
			assert.Equal(t, tt.wantName, got.Name)
			require.NoError(t, got.Validate())
		})
	}
}

var (
	oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidMD5       = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
	oidSHA1      = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSHA512224 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 5}
	oidSHA3256   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}
)

// pssAlgorithm is the RSASSA-PSS AlgorithmIdentifier with the given DER parameters, or
// without parameters when they are nil.
func pssAlgorithm(parameters []byte) pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{
		Algorithm:  oidRSASSAPSS,
		Parameters: asn1.RawValue{FullBytes: parameters},
	}
}

// hashAlgorithmDER encodes a hash AlgorithmIdentifier with NULL parameters or without any.
func hashAlgorithmDER(t *testing.T, oid asn1.ObjectIdentifier, null bool) []byte {
	t.Helper()

	elements := [][]byte{derValue(t, oid)}
	if null {
		elements = append(elements, asn1.NullBytes)
	}
	return derSequence(t, elements...)
}

// mgf1DER encodes the MGF1 AlgorithmIdentifier with the given hash AlgorithmIdentifier.
func mgf1DER(t *testing.T, hash []byte) []byte {
	t.Helper()
	return derSequence(t, derValue(t, oidMGF1), hash)
}

// derSequence encodes a SEQUENCE of DER elements.
func derSequence(t *testing.T, elements ...[]byte) []byte {
	t.Helper()

	der, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      bytes.Join(elements, nil),
	})
	require.NoError(t, err)
	return der
}

// derExplicit wraps a DER element in an explicit context-specific tag.
func derExplicit(t *testing.T, tag int, element []byte) []byte {
	t.Helper()

	der, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      element,
	})
	require.NoError(t, err)
	return der
}

func derValue(t *testing.T, value any) []byte {
	t.Helper()

	der, err := asn1.Marshal(value)
	require.NoError(t, err)
	return der
}
