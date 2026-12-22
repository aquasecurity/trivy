package cyclonedx_test

import (
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/cryptotest"
	"github.com/aquasecurity/trivy/pkg/clock"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/cyclonedx"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/uuid"
)

var (
	certificateDigest = strings.Repeat("a", 64)
	publicKeyDigest   = strings.Repeat("b", 64)
	encryptedDigest   = strings.Repeat("c", 64)

	baseLayerDiffID = "sha256:" + strings.Repeat("1", 64)
	userLayerDiffID = "sha256:" + strings.Repeat("2", 64)

	signatureAlgorithmDescriptor = ftypes.CryptoDescriptor{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "1.2.840.113549.1.1.11",
		},
	}
	keyAlgorithmDescriptor = ftypes.CryptoDescriptor{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      "1.2.840.113549.1.1.1",
			Parameters: "key-size=2048",
		},
	}
	publicKeyDescriptor = ftypes.CryptoDescriptor{
		Kind:    ftypes.CryptoKindKey,
		KeyType: ftypes.CryptoKeyTypePublic,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodSPKISHA256,
			Value:  publicKeyDigest,
		},
	}
)

func TestMarshaler_MarshalCryptoAssets(t *testing.T) {
	tests := []struct {
		name   string
		assets []ftypes.CryptoAsset
		want   []cdx.Component
	}{
		{
			name: "certificate",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindCertificate,
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodSHA256,
							Value:  certificateDigest,
						},
						Name: "example.com",
						Certificate: &ftypes.CryptoCertificate{
							Subject:               "CN=example.com,O=Example",
							Issuer:                "CN=Example CA,O=Example",
							SerialNumber:          "2a",
							NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
							NotAfter:              time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
							Format:                ftypes.CryptoCertificateFormatX509,
							KeyUsage:              []string{"digital signature", "certificate sign"},
							ExtendedKeyUsage:      []string{"server auth"},
							DNSNames:              []string{"example.com", "www.example.com"},
							EmailAddresses:        []string{"security@example.com"},
							IPAddresses:           []string{"192.0.2.1"},
							URIs:                  []string{"spiffe://example.com/service"},
							BasicConstraintsValid: true,
							IsCA:                  true,
							MaxPathLenZero:        true,
						},
						Relationships: []ftypes.CryptoRelationship{
							{
								Type:         ftypes.CryptoRelationshipSignedWith,
								RelatedAsset: signatureAlgorithmDescriptor,
							},
							{
								Type:         ftypes.CryptoRelationshipContains,
								RelatedAsset: publicKeyDescriptor,
							},
						},
					},
					FilePath: "etc/ssl/certs/server.crt",
					Encoding: ftypes.CryptoEncodingPEM,
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:certificate:sha256:" + certificateDigest,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "example.com",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeCertificate,
						CertificateProperties: &cdx.CertificateProperties{
							SerialNumber:      "2a",
							SubjectName:       "CN=example.com,O=Example",
							IssuerName:        "CN=Example CA,O=Example",
							NotValidBefore:    "2024-01-01T00:00:00+00:00",
							NotValidAfter:     "2025-01-01T00:00:00+00:00",
							CertificateFormat: "X.509",
							Fingerprint: &cdx.Hash{
								Algorithm: cdx.HashAlgoSHA256,
								Value:     certificateDigest,
							},
							CertificateExtensions: &[]cdx.CertificateExtension{
								{
									Common: &cdx.CommonCertificateExtension{
										Name:  cdx.CertExtBasicConstraints,
										Value: "CA:TRUE, pathlen:0",
									},
								},
								{
									Common: &cdx.CommonCertificateExtension{
										Name:  cdx.CertExtKeyUsage,
										Value: "digital signature, certificate sign",
									},
								},
								{
									Common: &cdx.CommonCertificateExtension{
										Name:  cdx.CertExtExtendedKeyUsage,
										Value: "server auth",
									},
								},
								{
									Common: &cdx.CommonCertificateExtension{
										Name:  cdx.CertExtSubjectAlternativeName,
										Value: "DNS:example.com, DNS:www.example.com, email:security@example.com, IP:192.0.2.1, URI:spiffe://example.com/service",
									},
								},
							},
							RelatedCryptographicAssets: &[]cdx.RelatedCryptographicAsset{
								{
									Type: "algorithm",
									Ref:  "crypto:algorithm:oid:1.2.840.113549.1.1.11",
								},
								{
									Type: "publicKey",
									Ref:  "crypto:key:public:spki-sha256:" + publicKeyDigest,
								},
							},
						},
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "etc/ssl/certs/server.crt"},
						},
					},
				},
			},
		},
		{
			name: "public key and its algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind:     ftypes.CryptoKindKey,
						KeyType:  ftypes.CryptoKeyTypePublic,
						Identity: publicKeyDescriptor.Identity,
						Name:     "RSA-2048 public key",
						Key: &ftypes.CryptoKey{
							Size: 2048,
						},
						Relationships: []ftypes.CryptoRelationship{{
							Type:         ftypes.CryptoRelationshipUsedWith,
							RelatedAsset: keyAlgorithmDescriptor,
						}},
					},
					FilePath: "opt/app/public.pem",
					Format:   ftypes.CryptoKeyFormatPKIX,
					Encoding: ftypes.CryptoEncodingPEM,
				},
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind:     ftypes.CryptoKindAlgorithm,
						Identity: keyAlgorithmDescriptor.Identity,
						Name:     "RSA-2048",
						Algorithm: &ftypes.CryptoAlgorithm{
							Primitive: ftypes.CryptoPrimitiveUnknown,
						},
					},
					FilePath: "opt/app/public.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.2.840.113549.1.1.1:key-size%3D2048",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "RSA-2048",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:              cdx.CryptoPrimitiveUnknown,
							ParameterSetIdentifier: "2048",
						},
						OID: "1.2.840.113549.1.1.1",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/public.pem"},
						},
					},
				},
				{
					BOMRef: "crypto:key:public:spki-sha256:" + publicKeyDigest,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "RSA-2048 public key",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
						RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
							Type: cdx.RelatedCryptoMaterialTypePublicKey,
							Size: new(2048),
							Fingerprint: &cdx.Hash{
								Algorithm: cdx.HashAlgoSHA256,
								Value:     publicKeyDigest,
							},
							RelatedCryptographicAssets: &[]cdx.RelatedCryptographicAsset{{
								Type: "algorithm",
								Ref:  "crypto:algorithm:oid:1.2.840.113549.1.1.1:key-size%3D2048",
							}},
						},
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/public.pem"},
						},
					},
				},
			},
		},
		{
			name: "encrypted private key",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind:    ftypes.CryptoKindKey,
						KeyType: ftypes.CryptoKeyTypePrivate,
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodEncryptedPKCS8SHA256,
							Value:  encryptedDigest,
						},
						Name: "Encrypted PKCS#8 private key",
						Key: &ftypes.CryptoKey{
							Encrypted: true,
						},
					},
					FilePath: "opt/app/private.pem",
					Format:   ftypes.CryptoKeyFormatPKCS8,
					Encoding: ftypes.CryptoEncodingPEM,
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:key:private:encrypted-pkcs8-sha256:" + encryptedDigest,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "Encrypted PKCS#8 private key",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
						RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
							Type: cdx.RelatedCryptoMaterialTypePrivateKey,
							Fingerprint: &cdx.Hash{
								Algorithm: cdx.HashAlgoSHA256,
								Value:     encryptedDigest,
							},
						},
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/private.pem"},
						},
					},
				},
			},
		},
		{
			name: "elliptic curve algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindAlgorithm,
						Identity: ftypes.CryptoIdentity{
							Method:     ftypes.CryptoMethodOID,
							Value:      "1.2.840.10045.2.1",
							Parameters: "curve=P-256",
						},
						Name: "EC-P-256",
						Algorithm: &ftypes.CryptoAlgorithm{
							Primitive:                ftypes.CryptoPrimitiveUnknown,
							ClassicalSecurityLevel:   new(128),
							NISTQuantumSecurityLevel: new(0),
						},
					},
					FilePath: "opt/app/ec.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.2.840.10045.2.1:curve%3DP-256",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "EC-P-256",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:     cdx.CryptoPrimitiveUnknown,
							EllipticCurve: "nist/P-256",
							// A NIST category of zero is reported, unlike a level that is not
							// estimated.
							ClassicalSecurityLevel:   new(128),
							NistQuantumSecurityLevel: new(0),
						},
						OID: "1.2.840.10045.2.1",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/ec.pem"},
						},
					},
				},
			},
		},
		{
			// FIPS 204 gives ML-DSA a NIST category and no classical strength.
			name: "ML-DSA algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindAlgorithm,
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodOID,
							Value:  "2.16.840.1.101.3.4.3.18",
						},
						Name: "ML-DSA-65",
						Algorithm: &ftypes.CryptoAlgorithm{
							Family:                   "ML-DSA",
							Primitive:                ftypes.CryptoPrimitiveSignature,
							NISTQuantumSecurityLevel: new(3),
						},
					},
					FilePath: "opt/app/mldsa.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:2.16.840.1.101.3.4.3.18",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "ML-DSA-65",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:                cdx.CryptoPrimitiveSignature,
							AlgorithmFamily:          "ML-DSA",
							NistQuantumSecurityLevel: new(3),
						},
						OID: "2.16.840.1.101.3.4.3.18",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/mldsa.pem"},
						},
					},
				},
			},
		},
		{
			// FIPS 203 gives ML-KEM a NIST category and no classical strength, and its primitive is kem.
			name: "ML-KEM algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindAlgorithm,
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodOID,
							Value:  "2.16.840.1.101.3.4.4.2",
						},
						Name: "ML-KEM-768",
						Algorithm: &ftypes.CryptoAlgorithm{
							Family:                   "ML-KEM",
							Primitive:                ftypes.CryptoPrimitiveKEM,
							NISTQuantumSecurityLevel: new(3),
						},
					},
					FilePath: "opt/app/mlkem.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:2.16.840.1.101.3.4.4.2",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "ML-KEM-768",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:                cdx.CryptoPrimitiveKEM,
							AlgorithmFamily:          "ML-KEM",
							NistQuantumSecurityLevel: new(3),
						},
						OID: "2.16.840.1.101.3.4.4.2",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/mlkem.pem"},
						},
					},
				},
			},
		},
		{
			name: "X25519 algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindAlgorithm,
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodOID,
							Value:  "1.3.101.110",
						},
						Name: "x25519",
						Algorithm: &ftypes.CryptoAlgorithm{
							Family:                   "ECDH",
							Primitive:                ftypes.CryptoPrimitiveKeyAgree,
							ClassicalSecurityLevel:   new(128),
							NISTQuantumSecurityLevel: new(0),
						},
					},
					FilePath: "opt/app/x25519.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.3.101.110",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "x25519",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:                cdx.CryptoPrimitiveKeyAgree,
							AlgorithmFamily:          "ECDH",
							ClassicalSecurityLevel:   new(128),
							NistQuantumSecurityLevel: new(0),
						},
						OID: "1.3.101.110",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/x25519.pem"},
						},
					},
				},
			},
		},
		{
			// FIPS 186 names a DSA parameter set by both L and N.
			name: "DSA algorithm",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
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
					FilePath: "opt/app/dsa.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.2.840.10040.4.1:key-size%3D2048%2Csubgroup-size%3D256",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "DSA-2048",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:              cdx.CryptoPrimitiveSignature,
							AlgorithmFamily:        "DSA",
							ParameterSetIdentifier: "2048-256",
						},
						OID: "1.2.840.10040.4.1",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/dsa.pem"},
						},
					},
				},
			},
		},
		{
			// Invalid parameters are left out rather than reported as they are.
			name: "algorithm with invalid parameters",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: ftypes.CryptoKindAlgorithm,
						Identity: ftypes.CryptoIdentity{
							Method:     ftypes.CryptoMethodOID,
							Value:      "1.2.840.113549.1.1.1",
							Parameters: "key-size=abc",
						},
						Name: "RSA",
						Algorithm: &ftypes.CryptoAlgorithm{
							Primitive: ftypes.CryptoPrimitiveUnknown,
						},
					},
					FilePath: "opt/app/rsa.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.2.840.113549.1.1.1:key-size%3Dabc",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "RSA",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive: cdx.CryptoPrimitiveUnknown,
						},
						OID: "1.2.840.113549.1.1.1",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/rsa.pem"},
						},
					},
				},
			},
		},
		{
			name: "kind without matching details",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind:     ftypes.CryptoKindKey,
						KeyType:  ftypes.CryptoKeyTypePublic,
						Identity: publicKeyDescriptor.Identity,
						Name:     "RSA-2048 public key",
					},
					FilePath: "opt/app/public.pem",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:key:public:spki-sha256:" + publicKeyDigest,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "RSA-2048 public key",
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "opt/app/public.pem"},
						},
					},
				},
			},
		},
		{
			name: "unknown kind",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
						Kind: "protocol",
						Identity: ftypes.CryptoIdentity{
							Method: ftypes.CryptoMethodSHA256,
							Value:  certificateDigest,
						},
						Name: "TLS 1.3",
					},
					FilePath: "etc/app/tls.conf",
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:protocol:sha256:" + certificateDigest,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3",
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{Location: "etc/app/tls.conf"},
						},
					},
				},
			},
		},
		{
			name: "one asset found in several files",
			assets: []ftypes.CryptoAsset{
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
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
					FilePath: "etc/ssl/certs/ca-certificates.crt",
					Layer:    ftypes.Layer{DiffID: baseLayerDiffID},
				},
				{
					CryptoAssetInfo: ftypes.CryptoAssetInfo{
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
					FilePath: "opt/app/server.crt",
					Layer:    ftypes.Layer{DiffID: userLayerDiffID},
				},
			},
			want: []cdx.Component{
				{
					BOMRef: "crypto:algorithm:oid:1.2.840.113549.1.1.11",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "RSA-PKCS1-1.5-SHA-256",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
						AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
							Primitive:       cdx.CryptoPrimitiveSignature,
							AlgorithmFamily: "RSASSA-PKCS1",
						},
						OID: "1.2.840.113549.1.1.11",
					},
					Evidence: &cdx.Evidence{
						Occurrences: &[]cdx.EvidenceOccurrence{
							{
								Location:          "etc/ssl/certs/ca-certificates.crt",
								AdditionalContext: "aquasecurity:trivy:LayerDiffID=" + baseLayerDiffID,
							},
							{
								Location:          "opt/app/server.crt",
								AdditionalContext: "aquasecurity:trivy:LayerDiffID=" + userLayerDiffID,
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := clock.With(t.Context(), time.Date(2021, 8, 25, 12, 20, 30, 5, time.UTC))
			uuid.SetFakeUUID(t, "3ff14136-e09f-4df9-80ea-%012d")

			marshaler := cyclonedx.NewMarshaler("dev")
			got, err := marshaler.MarshalReport(ctx, cryptoReport(tt.assets))
			require.NoError(t, err)

			assets := lo.Filter(lo.FromPtr(got.Components), func(component cdx.Component, _ int) bool {
				return component.Type == cdx.ComponentTypeCryptographicAsset
			})
			assert.Equal(t, tt.want, assets)
		})
	}
}

// Every reference between cryptographic assets points at a component of the same document.
func TestMarshaler_MarshalCryptoAssetReferences(t *testing.T) {
	certificate := ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind: ftypes.CryptoKindCertificate,
			Identity: ftypes.CryptoIdentity{
				Method: ftypes.CryptoMethodSHA256,
				Value:  certificateDigest,
			},
			Name: "example.com",
			Certificate: &ftypes.CryptoCertificate{
				Subject: "CN=example.com",
				Issuer:  "CN=example.com",
				Format:  ftypes.CryptoCertificateFormatX509,
			},
			Relationships: []ftypes.CryptoRelationship{
				{
					Type:         ftypes.CryptoRelationshipSignedWith,
					RelatedAsset: signatureAlgorithmDescriptor,
				},
				{
					Type:         ftypes.CryptoRelationshipContains,
					RelatedAsset: publicKeyDescriptor,
				},
			},
		},
		FilePath: "etc/ssl/certs/server.crt",
	}
	signatureAlgorithm := ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind:     ftypes.CryptoKindAlgorithm,
			Identity: signatureAlgorithmDescriptor.Identity,
			Name:     "RSA-PKCS1-1.5-SHA-256",
			Algorithm: &ftypes.CryptoAlgorithm{
				Family:    "RSASSA-PKCS1",
				Primitive: ftypes.CryptoPrimitiveSignature,
			},
		},
		FilePath: "etc/ssl/certs/server.crt",
	}
	key := ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind:     ftypes.CryptoKindKey,
			KeyType:  ftypes.CryptoKeyTypePublic,
			Identity: publicKeyDescriptor.Identity,
			Name:     "RSA-2048 public key",
			Key:      &ftypes.CryptoKey{Size: 2048},
			Relationships: []ftypes.CryptoRelationship{{
				Type:         ftypes.CryptoRelationshipUsedWith,
				RelatedAsset: keyAlgorithmDescriptor,
			}},
		},
		FilePath: "etc/ssl/certs/server.crt",
	}
	keyAlgorithm := ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind:      ftypes.CryptoKindAlgorithm,
			Identity:  keyAlgorithmDescriptor.Identity,
			Name:      "RSA-2048",
			Algorithm: &ftypes.CryptoAlgorithm{Primitive: ftypes.CryptoPrimitiveUnknown},
		},
		FilePath: "etc/ssl/certs/server.crt",
	}

	ctx := clock.With(t.Context(), time.Date(2021, 8, 25, 12, 20, 30, 5, time.UTC))
	uuid.SetFakeUUID(t, "3ff14136-e09f-4df9-80ea-%012d")

	marshaler := cyclonedx.NewMarshaler("dev")
	got, err := marshaler.MarshalReport(ctx, cryptoReport([]ftypes.CryptoAsset{
		certificate,
		signatureAlgorithm,
		key,
		keyAlgorithm,
	}))
	require.NoError(t, err)

	refs := lo.SliceToMap(lo.FromPtr(got.Components), func(component cdx.Component) (string, struct{}) {
		return component.BOMRef, struct{}{}
	})

	var related []cdx.RelatedCryptographicAsset
	for _, component := range lo.FromPtr(got.Components) {
		if component.CryptoProperties == nil {
			continue
		}
		if properties := component.CryptoProperties.CertificateProperties; properties != nil {
			related = append(related, lo.FromPtr(properties.RelatedCryptographicAssets)...)
		}
		if properties := component.CryptoProperties.RelatedCryptoMaterialProperties; properties != nil {
			related = append(related, lo.FromPtr(properties.RelatedCryptographicAssets)...)
		}
	}

	require.Len(t, related, 3)
	for _, reference := range related {
		assert.Contains(t, refs, reference.Ref)
	}
}

// A cryptographic asset depends on nothing, which CycloneDX states by declaring the
// component as an empty element of the dependency graph.
func TestMarshaler_MarshalCryptoAssetDependencies(t *testing.T) {
	ctx := clock.With(t.Context(), time.Date(2021, 8, 25, 12, 20, 30, 5, time.UTC))
	uuid.SetFakeUUID(t, "3ff14136-e09f-4df9-80ea-%012d")

	marshaler := cyclonedx.NewMarshaler("dev")
	got, err := marshaler.MarshalReport(ctx, cryptoReport([]ftypes.CryptoAsset{
		cryptotest.CertificateAsset(),
		cryptotest.AlgorithmAsset(),
	}))
	require.NoError(t, err)

	dependencies := lo.SliceToMap(lo.FromPtr(got.Dependencies), func(dependency cdx.Dependency) (string, *[]string) {
		return dependency.Ref, dependency.Dependencies
	})

	assets := lo.Filter(lo.FromPtr(got.Components), func(component cdx.Component, _ int) bool {
		return component.Type == cdx.ComponentTypeCryptographicAsset
	})
	require.Len(t, assets, 2)

	for _, asset := range assets {
		deps, ok := dependencies[asset.BOMRef]
		require.True(t, ok, asset.BOMRef)
		require.NotNil(t, deps, asset.BOMRef)
		assert.Empty(t, *deps, asset.BOMRef)
	}
}

func cryptoReport(assets []ftypes.CryptoAsset) types.Report {
	return types.Report{
		SchemaVersion: 2,
		ArtifactName:  "debian:12",
		ArtifactType:  ftypes.TypeContainerImage,
		Results: types.Results{
			{
				Target:       "debian:12",
				Class:        types.ClassCrypto,
				CryptoAssets: assets,
			},
		},
	}
}
