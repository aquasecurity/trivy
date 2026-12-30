package types_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/cryptotest"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestCryptoAlgorithmJSON(t *testing.T) {
	t.Parallel()

	got, err := json.Marshal(types.CryptoAlgorithm{})
	require.NoError(t, err)
	assert.JSONEq(t, `{"Primitive":""}`, string(got))
}

// TestDigestIdentity checks the value against the SHA-256 vector published for "abc" in
// FIPS 180-2 appendix B.1, and against the canonical form Validate requires.
func TestDigestIdentity(t *testing.T) {
	t.Parallel()

	identity := types.DigestIdentity(types.CryptoMethodSHA256, []byte("abc"))
	assert.Equal(t, types.CryptoIdentity{
		Method: types.CryptoMethodSHA256,
		Value:  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	}, identity)

	descriptor := types.CryptoDescriptor{
		Kind:     types.CryptoKindCertificate,
		Identity: identity,
	}
	require.NoError(t, descriptor.Validate())
}

func TestCryptoAssetDescriptor(t *testing.T) {
	t.Parallel()

	asset := cryptotest.PublicKeyAsset()
	// Descriptor projects the fields that make up the asset's identity.
	want := types.CryptoDescriptor{
		Kind:    types.CryptoKindKey,
		KeyType: types.CryptoKeyTypePublic,
		Identity: types.CryptoIdentity{
			Method: types.CryptoMethodSPKISHA256,
			Value:  strings.Repeat("b", 64),
		},
	}
	assert.Equal(t, want, asset.Descriptor())

	asset.Kind = types.CryptoKindAlgorithm
	asset.KeyType = ""
	asset.Identity = types.CryptoIdentity{
		Method:     types.CryptoMethodOID,
		Value:      "1.2.840.10045.2.1",
		Parameters: "curve=P-256",
	}
	// Changes to those fields are reflected in the next projection.
	want = types.CryptoDescriptor{
		Kind: types.CryptoKindAlgorithm,
		Identity: types.CryptoIdentity{
			Method:     types.CryptoMethodOID,
			Value:      "1.2.840.10045.2.1",
			Parameters: "curve=P-256",
		},
	}
	assert.Equal(t, want, asset.Descriptor())
}

func TestCryptoAssetValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		asset   types.CryptoAsset
		wantErr string
	}{
		{
			name:    "certificate",
			asset:   cryptotest.CertificateAsset(),
			wantErr: "",
		},
		{
			name: "DER certificate",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = types.CryptoEncodingDER
			})),
			wantErr: "",
		},
		{
			name: "explicit zero certificate path length",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate.MaxPathLenZero = true
			})),
			wantErr: "",
		},
		{
			name: "non-zero certificate path length with zero flag",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate.MaxPathLen = 1
				a.Certificate.MaxPathLenZero = true
			})),
			wantErr: "certificate path length zero flag requires zero path length",
		},
		{
			name:    "public key",
			asset:   cryptotest.PublicKeyAsset(),
			wantErr: "",
		},
		{
			name: "derived public key without format or encoding",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Format = ""
				a.Encoding = ""
			})),
			wantErr: "",
		},
		{
			name:    "private key",
			asset:   cryptotest.PrivateKeyAsset(),
			wantErr: "",
		},
		{
			name:    "encrypted private key",
			asset:   cryptotest.EncryptedPrivateKeyAsset(),
			wantErr: "",
		},
		{
			name:    "RFC 1423 encrypted private key",
			asset:   cryptotest.RFC1423EncryptedPrivateKeyAsset(),
			wantErr: "",
		},
		{
			name:    "algorithm without parameters",
			asset:   cryptotest.AlgorithmAsset(),
			wantErr: "",
		},
		{
			name: "algorithm with key size",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Identity.Parameters = "key-size=2048"
			})),
			wantErr: "",
		},
		{
			name: "algorithm with curve",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Identity.Parameters = "curve=P-256"
			})),
			wantErr: "",
		},
		{
			name: "missing detail",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate = nil
			})),
			wantErr: "asset must contain exactly one detail, got 0",
		},
		{
			name: "multiple details",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Key = &types.CryptoKey{}
			})),
			wantErr: "asset must contain exactly one detail, got 2",
		},
		{
			name: "certificate detail on key",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate = &types.CryptoCertificate{Format: types.CryptoCertificateFormatX509}
				a.Key = nil
			})),
			wantErr: `asset kind "key" requires key details`,
		},
		{
			name: "key detail on algorithm",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Key = &types.CryptoKey{}
				a.Algorithm = nil
			})),
			wantErr: `asset kind "algorithm" requires algorithm details`,
		},
		{
			name: "algorithm detail on certificate",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm = &types.CryptoAlgorithm{Primitive: types.CryptoPrimitiveUnknown}
				a.Certificate = nil
			})),
			wantErr: `asset kind "certificate" requires certificate details`,
		},
		{
			name: "unencrypted encrypted container",
			asset: cryptotest.EncryptedPrivateKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Key.Encrypted = false
			})),
			wantErr: `key encrypted flag does not match identification method "encrypted-pkcs8-sha256"`,
		},
		{
			name: "encrypted plain key",
			asset: cryptotest.PrivateKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Key.Encrypted = true
			})),
			wantErr: `key encrypted flag does not match identification method "spki-sha256"`,
		},
		{
			name: "unknown certificate format",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate.Format = "PEM"
			})),
			wantErr: `unknown certificate format "PEM"`,
		},
		{
			name: "unknown encoding",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = "SSH"
			})),
			wantErr: `unknown encoding "SSH"`,
		},
		{
			name: "certificate without an encoding",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = ""
			})),
			wantErr: `asset kind "certificate" requires an encoding`,
		},
		{
			name: "key container without an encoding",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = ""
			})),
			wantErr: `asset kind "key" requires an encoding`,
		},
		{
			name: "encoding on a key without a container",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Format = ""
			})),
			wantErr: "key without a container has no encoded form",
		},
		{
			name: "unknown keystore type",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Keystore = "JCEKS"
			})),
			wantErr: `unknown keystore type "JCEKS"`,
		},
		{
			name: "DER certificate in a keystore",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = types.CryptoEncodingDER
				a.Keystore = types.CryptoKeystorePKCS12
			})),
			wantErr: "",
		},
		{
			name: "PEM certificate in a keystore",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = types.CryptoEncodingPEM
				a.Keystore = types.CryptoKeystorePKCS12
			})),
			wantErr: `keystore "PKCS#12" requires DER encoding`,
		},
		{
			name: "algorithm in a keystore",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Keystore = types.CryptoKeystorePKCS12
			})),
			wantErr: `keystore "PKCS#12" requires DER encoding`,
		},
		{
			name: "unknown key container format",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Format = "OpenSSH"
			})),
			wantErr: `unknown key container format "OpenSSH"`,
		},
		{
			name: "key container format on a certificate",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Format = types.CryptoKeyFormatPKCS8
			})),
			wantErr: `asset kind "certificate" has no key container`,
		},
		{
			name: "encoding on an algorithm",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Encoding = types.CryptoEncodingPEM
			})),
			wantErr: `asset kind "algorithm" has no encoded form`,
		},
		{
			name: "X25519 key agreement algorithm",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Identity.Value = "1.3.101.110"
				a.Name = "x25519"
				a.Algorithm = &types.CryptoAlgorithm{
					Family:                   "ECDH",
					Primitive:                types.CryptoPrimitiveKeyAgree,
					ClassicalSecurityLevel:   new(128),
					NISTQuantumSecurityLevel: new(0),
				}
			})),
		},
		{
			name: "X448 key agreement algorithm",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Identity.Value = "1.3.101.111"
				a.Name = "x448"
				a.Algorithm = &types.CryptoAlgorithm{
					Family:                   "ECDH",
					Primitive:                types.CryptoPrimitiveKeyAgree,
					ClassicalSecurityLevel:   new(224),
					NISTQuantumSecurityLevel: new(0),
				}
			})),
		},
		{
			name: "unknown primitive",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.Primitive = "hash"
			})),
			wantErr: `unknown algorithm primitive "hash"`,
		},
		{
			name: "algorithm with security levels",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.ClassicalSecurityLevel = new(112)
				a.Algorithm.NISTQuantumSecurityLevel = new(0)
			})),
			wantErr: "",
		},
		{
			name: "highest NIST quantum security level",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.NISTQuantumSecurityLevel = new(6)
			})),
			wantErr: "",
		},
		{
			name: "negative classical security level",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.ClassicalSecurityLevel = new(-1)
			})),
			wantErr: "classical security level must be positive",
		},
		{
			name: "zero classical security level",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.ClassicalSecurityLevel = new(0)
			})),
			wantErr: "classical security level must be positive",
		},
		{
			name: "NIST quantum security level above 6",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.NISTQuantumSecurityLevel = new(7)
			})),
			wantErr: "NIST quantum security level must be between 0 and 6",
		},
		{
			name: "negative NIST quantum security level",
			asset: cryptotest.AlgorithmAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Algorithm.NISTQuantumSecurityLevel = new(-1)
			})),
			wantErr: "NIST quantum security level must be between 0 and 6",
		},
		{
			name: "negative key size",
			asset: cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Key.Size = -1
			})),
			wantErr: "key size must not be negative",
		},
		{
			name: "negative normalized path length",
			asset: cryptotest.CertificateAsset(cryptotest.WithMutate(func(a *types.CryptoAsset) {
				a.Certificate.MaxPathLen = -1
			})),
			wantErr: "certificate path length must not be negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.asset.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestCryptoAssetValidateRelationships(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		relationship  types.CryptoRelationship
		selfReference bool
		wantErr       string
	}{
		{
			name: "contains",
			relationship: types.CryptoRelationship{
				Type:         types.CryptoRelationshipContains,
				RelatedAsset: cryptotest.PublicKeyDescriptor(),
			},
		},
		{
			name: "signed with",
			relationship: types.CryptoRelationship{
				Type:         types.CryptoRelationshipSignedWith,
				RelatedAsset: cryptotest.PublicKeyDescriptor(),
			},
		},
		{
			name: "used with",
			relationship: types.CryptoRelationship{
				Type:         types.CryptoRelationshipUsedWith,
				RelatedAsset: cryptotest.PublicKeyDescriptor(),
			},
		},
		{
			name: "corresponds to",
			relationship: types.CryptoRelationship{
				Type:         types.CryptoRelationshipCorrespondsTo,
				RelatedAsset: cryptotest.PublicKeyDescriptor(),
			},
		},
		{
			name: "unknown type",
			relationship: types.CryptoRelationship{
				Type:         "issued_by",
				RelatedAsset: cryptotest.PublicKeyDescriptor(),
			},
			wantErr: `unknown relationship type "issued_by"`,
		},
		{
			name: "invalid related descriptor",
			relationship: types.CryptoRelationship{
				Type: types.CryptoRelationshipContains,
				RelatedAsset: types.CryptoDescriptor{
					Kind: types.CryptoKindAlgorithm,
					Identity: types.CryptoIdentity{
						Method: types.CryptoMethodOID,
						Value:  "1.02.3",
					},
				},
			},
			wantErr: "identification value must be a canonical OID",
		},
		{
			name: "self-reference",
			relationship: types.CryptoRelationship{
				Type: types.CryptoRelationshipContains,
			},
			selfReference: true,
			wantErr:       "relationship 0 refers to the source asset",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := cryptotest.CertificateAsset()
			if tt.selfReference {
				tt.relationship.RelatedAsset = a.Descriptor()
			}
			a.Relationships = []types.CryptoRelationship{tt.relationship}

			err := a.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestCryptoAssetClone(t *testing.T) {
	t.Parallel()

	t.Run("certificate", func(t *testing.T) {
		t.Parallel()

		source := cryptotest.CertificateAsset()
		source.Layer = types.Layer{
			Size:      1024,
			Digest:    "sha256:layer",
			DiffID:    "sha256:diff-id",
			CreatedBy: "COPY certificate.pem /etc/ssl/",
		}
		source.Certificate.KeyUsage = []string{"digital signature"}
		source.Certificate.ExtendedKeyUsage = []string{"server auth"}
		source.Certificate.DNSNames = []string{"example.com"}
		source.Certificate.EmailAddresses = []string{"security@example.com"}
		source.Certificate.IPAddresses = []string{"192.0.2.1"}
		source.Certificate.URIs = []string{"spiffe://example.com/service"}
		source.Relationships = []types.CryptoRelationship{{
			Type:         types.CryptoRelationshipContains,
			RelatedAsset: cryptotest.PublicKeyDescriptor(),
		}}

		clone := source.Clone()
		require.NotSame(t, source.Certificate, clone.Certificate)
		assert.Equal(t, source, clone)

		// Mutating every nested mutable field proves the clone shares no mutable storage with the source.
		clone.Certificate.Subject = "changed"
		clone.Certificate.KeyUsage[0] = "changed"
		clone.Certificate.ExtendedKeyUsage[0] = "changed"
		clone.Certificate.DNSNames[0] = "changed"
		clone.Certificate.EmailAddresses[0] = "changed"
		clone.Certificate.IPAddresses[0] = "changed"
		clone.Certificate.URIs[0] = "changed"
		clone.Relationships[0].Type = types.CryptoRelationshipSignedWith

		assert.Equal(t, "CN=example.test", source.Certificate.Subject)
		assert.Equal(t, []string{"digital signature"}, source.Certificate.KeyUsage)
		assert.Equal(t, []string{"server auth"}, source.Certificate.ExtendedKeyUsage)
		assert.Equal(t, []string{"example.com"}, source.Certificate.DNSNames)
		assert.Equal(t, []string{"security@example.com"}, source.Certificate.EmailAddresses)
		assert.Equal(t, []string{"192.0.2.1"}, source.Certificate.IPAddresses)
		assert.Equal(t, []string{"spiffe://example.com/service"}, source.Certificate.URIs)
		assert.Equal(t, types.CryptoRelationshipContains, source.Relationships[0].Type)
	})

	t.Run("key", func(t *testing.T) {
		t.Parallel()

		source := cryptotest.PublicKeyAsset()
		clone := source.Clone()
		require.NotSame(t, source.Key, clone.Key)
		assert.Equal(t, source, clone)

		clone.Key.Size = 4096
		assert.Equal(t, 2048, source.Key.Size)
	})

	t.Run("algorithm", func(t *testing.T) {
		t.Parallel()

		source := cryptotest.AlgorithmAsset()
		source.Algorithm.ClassicalSecurityLevel = new(112)
		source.Algorithm.NISTQuantumSecurityLevel = new(0)
		clone := source.Clone()
		require.NotSame(t, source.Algorithm, clone.Algorithm)
		assert.Equal(t, source, clone)

		clone.Algorithm.Family = "changed"
		*clone.Algorithm.ClassicalSecurityLevel = 128
		*clone.Algorithm.NISTQuantumSecurityLevel = 1
		assert.Empty(t, source.Algorithm.Family)
		assert.Equal(t, 112, *source.Algorithm.ClassicalSecurityLevel)
		assert.Equal(t, 0, *source.Algorithm.NISTQuantumSecurityLevel)
	})
}

func TestCryptoAssetsFinalize_AssetID(t *testing.T) {
	base := cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(asset *types.CryptoAsset) {
		asset.Layer = types.Layer{DiffID: "sha256:9a4f"}
	}))

	tests := []struct {
		name   string
		mutate func(*types.CryptoAsset)
		same   bool
	}{
		{
			name:   "same asset",
			mutate: func(*types.CryptoAsset) {},
			same:   true,
		},
		{
			name: "different name and encoding",
			mutate: func(asset *types.CryptoAsset) {
				asset.Name = "RSA-2048 public key"
				asset.Encoding = types.CryptoEncodingDER
			},
			same: true,
		},
		{
			name: "different identity",
			mutate: func(asset *types.CryptoAsset) {
				asset.Identity.Value = "4f1c"
			},
		},
		{
			name: "different file path",
			mutate: func(asset *types.CryptoAsset) {
				asset.FilePath = "/etc/other.pem"
			},
		},
		{
			name: "same file in a different layer",
			mutate: func(asset *types.CryptoAsset) {
				asset.Layer.DiffID = "sha256:3c1d"
			},
			same: true,
		},
		{
			name: "key without a container of its own",
			mutate: func(asset *types.CryptoAsset) {
				asset.Format = ""
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			other := cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(asset *types.CryptoAsset) {
				asset.Layer = base.Layer
				tt.mutate(asset)
			}))
			assets := types.CryptoAssets{base, other}
			assets.Finalize()
			assert.NotEmpty(t, assets[0].AssetID)
			assert.Equal(t, tt.same, assets[0].AssetID == assets[1].AssetID)
		})
	}
}

func TestCryptoAssetsFinalize_KeyPairs(t *testing.T) {
	publicKey := cryptotest.PublicKeyAsset()
	otherPublicKey := cryptotest.PublicKeyAsset(cryptotest.WithMutate(func(asset *types.CryptoAsset) {
		asset.Identity.Value = strings.Repeat("d", 64)
		asset.FilePath = "etc/ssl/certs/other.pem"
	}))
	correspondsTo := types.CryptoRelationship{
		Type:         types.CryptoRelationshipCorrespondsTo,
		RelatedAsset: publicKey.Descriptor(),
	}
	privateKeyAt := func(path string, relationships ...types.CryptoRelationship) types.CryptoAsset {
		return cryptotest.PrivateKeyAsset(cryptotest.WithMutate(func(asset *types.CryptoAsset) {
			asset.FilePath = path
			asset.Relationships = relationships
		}))
	}

	tests := []struct {
		name   string
		assets types.CryptoAssets
		want   types.CryptoAssets
	}{
		{
			name:   "a private key found without its public half",
			assets: types.CryptoAssets{privateKeyAt("etc/ssl/private/server.key")},
			want:   types.CryptoAssets{privateKeyAt("etc/ssl/private/server.key")},
		},
		{
			name: "a private key and the public key derived from it",
			assets: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key"),
				publicKey,
			},
			want: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key", correspondsTo),
				publicKey,
			},
		},
		{
			name: "another public key of the same size",
			assets: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key"),
				otherPublicKey,
				publicKey,
			},
			want: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key", correspondsTo),
				otherPublicKey,
				publicKey,
			},
		},
		{
			name: "the same private key found in two files",
			assets: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key"),
				privateKeyAt("opt/app/server.key"),
				publicKey,
			},
			want: types.CryptoAssets{
				privateKeyAt("etc/ssl/private/server.key", correspondsTo),
				privateKeyAt("opt/app/server.key", correspondsTo),
				publicKey,
			},
		},
		{
			name: "an encrypted container is identified by the container itself",
			assets: types.CryptoAssets{
				cryptotest.EncryptedPrivateKeyAsset(),
				publicKey,
			},
			want: types.CryptoAssets{
				cryptotest.EncryptedPrivateKeyAsset(),
				publicKey,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.assets.Finalize()
			// IDs are covered by the other test
			for i := range tt.assets {
				tt.assets[i].AssetID = ""
			}
			assert.Equal(t, tt.want, tt.assets)
		})
	}
}
