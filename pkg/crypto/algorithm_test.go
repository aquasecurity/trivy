package crypto_test

import (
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
			// RSASSA-PSS is left out of the catalog because its variants share one OID.
			name: "algorithm outside the catalog",
			oid:  "1.2.840.113549.1.1.10",
			want: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindAlgorithm,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodOID,
					Value:  "1.2.840.113549.1.1.10",
				},
				Name: "1.2.840.113549.1.1.10",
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
