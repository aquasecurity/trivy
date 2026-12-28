package scanner_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/crypto"
	"github.com/aquasecurity/trivy/pkg/crypto/scanner"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

var (
	now = time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)

	layer = ftypes.Layer{
		Digest: "sha256:3c1d",
		DiffID: "sha256:9a4f",
	}
)

func algorithmDescriptor(oid, parameters string) ftypes.CryptoDescriptor {
	return ftypes.CryptoDescriptor{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      oid,
			Parameters: parameters,
		},
	}
}

// withID sets the ID the scan assigns to the asset.
func withID(asset ftypes.CryptoAsset) ftypes.CryptoAsset {
	assets := ftypes.CryptoAssets{asset}
	assets.Finalize()
	return assets[0]
}

func certificate(filePath, signatureOID string, notAfter time.Time) ftypes.CryptoAsset {
	return signedCertificate(filePath, algorithmDescriptor(signatureOID, ""), notAfter)
}

func signedCertificate(filePath string, signature ftypes.CryptoDescriptor, notAfter time.Time) ftypes.CryptoAsset {
	return withID(ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind: ftypes.CryptoKindCertificate,
			Identity: ftypes.CryptoIdentity{
				Method: ftypes.CryptoMethodSHA256,
				Value:  "5e0b",
			},
			Name: "CN=legacy.example.com",
			Certificate: &ftypes.CryptoCertificate{
				Subject:  "CN=legacy.example.com",
				NotAfter: notAfter,
				Format:   ftypes.CryptoCertificateFormatX509,
			},
			Relationships: []ftypes.CryptoRelationship{{
				Type:         ftypes.CryptoRelationshipSignedWith,
				RelatedAsset: signature,
			}},
		},
		FilePath: filePath,
		Encoding: ftypes.CryptoEncodingPEM,
		Layer:    layer,
	})
}

func publicKey(filePath, algorithmOID string, size int, format ftypes.CryptoKeyFormat) ftypes.CryptoAsset {
	return withID(ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind:    ftypes.CryptoKindKey,
			KeyType: ftypes.CryptoKeyTypePublic,
			Identity: ftypes.CryptoIdentity{
				Method: ftypes.CryptoMethodSPKISHA256,
				Value:  "4f1c",
			},
			Name: "RSA public key",
			Key: &ftypes.CryptoKey{
				Size: size,
			},
			Relationships: []ftypes.CryptoRelationship{{
				Type:         ftypes.CryptoRelationshipUsedWith,
				RelatedAsset: algorithmDescriptor(algorithmOID, ""),
			}},
		},
		FilePath: filePath,
		Format:   format,
		Layer:    layer,
	})
}

func ecKey(t *testing.T, curve elliptic.Curve, k int, keyType ftypes.CryptoKeyType) ftypes.CryptoAsset {
	t.Helper()

	var pub *ecdsa.PublicKey
	if k == 0 {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		pub = &priv.PublicKey
	} else {
		scalar := make([]byte, (curve.Params().BitSize+7)/8)
		big.NewInt(int64(k)).FillBytes(scalar)
		priv, err := ecdsa.ParseRawPrivateKey(curve, scalar)
		require.NoError(t, err)
		pub = &priv.PublicKey
	}

	key, _, err := crypto.DescribeKey(pub, keyType)
	require.NoError(t, err)
	return withID(ftypes.CryptoAsset{
		CryptoAssetInfo: key,
		FilePath:        "key.pem",
		Format:          ftypes.CryptoKeyFormatPKIX,
		Layer:           layer,
	})
}

func algorithm(filePath, oid, parameters string, classicalLevel *int) ftypes.CryptoAsset {
	return withID(ftypes.CryptoAsset{
		CryptoAssetInfo: ftypes.CryptoAssetInfo{
			Kind:     ftypes.CryptoKindAlgorithm,
			Identity: algorithmDescriptor(oid, parameters).Identity,
			Name:     "EC algorithm",
			Algorithm: &ftypes.CryptoAlgorithm{
				Primitive:              ftypes.CryptoPrimitiveUnknown,
				ClassicalSecurityLevel: classicalLevel,
			},
		},
		FilePath: filePath,
		Layer:    layer,
	})
}

func finding(ruleID, title, severity string, asset ftypes.CryptoAsset, evidence types.CryptoEvidence) types.CryptoFinding {
	return types.CryptoFinding{
		RuleID:   ruleID,
		Title:    title,
		Severity: severity,
		AssetID:  asset.AssetID,
		Evidence: evidence,
	}
}

func sha1Finding(asset ftypes.CryptoAsset, name, oid string) types.CryptoFinding {
	return finding("CRYPTO-0001", "SHA-1 certificate signature", "MEDIUM", asset,
		types.CryptoEvidence{
			SignatureAlgorithm:    name,
			SignatureAlgorithmOID: oid,
		})
}

func brokenHashFinding(asset ftypes.CryptoAsset, name, oid string) types.CryptoFinding {
	return finding("CRYPTO-0006", "MD2, MD4 or MD5 certificate signature", "HIGH", asset,
		types.CryptoEvidence{
			SignatureAlgorithm:    name,
			SignatureAlgorithmOID: oid,
		})
}

func smallRSAKeyFinding(asset ftypes.CryptoAsset) types.CryptoFinding {
	return finding("CRYPTO-0002", "Small RSA key", "HIGH", asset,
		types.CryptoEvidence{
			KeySize: asset.Key.Size,
		})
}

func expiredFinding(asset ftypes.CryptoAsset) types.CryptoFinding {
	return finding("CRYPTO-0004", "Expired certificate", "MEDIUM", asset,
		types.CryptoEvidence{
			NotAfter: asset.Certificate.NotAfter,
		})
}

const (
	oidRSAEncryption = "1.2.840.113549.1.1.1"
	oidRSASSAPSS     = "1.2.840.113549.1.1.10"
	oidECPublicKey   = "1.2.840.10045.2.1"
	oidSHA256WithRSA = "1.2.840.113549.1.1.11"
)

func TestScan(t *testing.T) {
	valid := now.AddDate(1, 0, 0)

	tests := []struct {
		name   string
		assets []ftypes.CryptoAsset
		want   []types.CryptoFinding
	}{
		{
			name:   "SHA-1 with RSA",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.113549.1.1.5", valid)},
			want: []types.CryptoFinding{
				sha1Finding(certificate("cert.pem", "1.2.840.113549.1.1.5", valid), "RSA-PKCS1-1.5-SHA-1", "1.2.840.113549.1.1.5"),
			},
		},
		{
			name:   "SHA-1 with RSA under the OIW arc",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.3.14.3.2.29", valid)},
			want: []types.CryptoFinding{
				sha1Finding(certificate("cert.pem", "1.3.14.3.2.29", valid), "RSA-PKCS1-1.5-SHA-1", "1.3.14.3.2.29"),
			},
		},
		{
			name:   "DSA with SHA-1",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.10040.4.3", valid)},
			want: []types.CryptoFinding{
				sha1Finding(certificate("cert.pem", "1.2.840.10040.4.3", valid), "DSA-SHA-1", "1.2.840.10040.4.3"),
			},
		},
		{
			name:   "ECDSA with SHA-1",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.10045.4.1", valid)},
			want: []types.CryptoFinding{
				sha1Finding(certificate("cert.pem", "1.2.840.10045.4.1", valid), "ECDSA-SHA-1", "1.2.840.10045.4.1"),
			},
		},
		{
			name:   "MD2 with RSA",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.113549.1.1.2", valid)},
			want: []types.CryptoFinding{
				brokenHashFinding(certificate("cert.pem", "1.2.840.113549.1.1.2", valid), "RSA-PKCS1-1.5-MD2", "1.2.840.113549.1.1.2"),
			},
		},
		{
			name:   "MD4 with RSA",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.113549.1.1.3", valid)},
			want: []types.CryptoFinding{
				brokenHashFinding(certificate("cert.pem", "1.2.840.113549.1.1.3", valid), "RSA-PKCS1-1.5-MD4", "1.2.840.113549.1.1.3"),
			},
		},
		{
			name:   "MD5 with RSA",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", "1.2.840.113549.1.1.4", valid)},
			want: []types.CryptoFinding{
				brokenHashFinding(certificate("cert.pem", "1.2.840.113549.1.1.4", valid), "RSA-PKCS1-1.5-MD5", "1.2.840.113549.1.1.4"),
			},
		},
		{
			name: "RSA-PSS with SHA-1",
			assets: []ftypes.CryptoAsset{
				signedCertificate("cert.pem", algorithmDescriptor(oidRSASSAPSS, "hash=SHA-1,mgf1-hash=SHA-1,salt-length=20"), valid),
			},
			want: []types.CryptoFinding{
				sha1Finding(
					signedCertificate("cert.pem", algorithmDescriptor(oidRSASSAPSS, "hash=SHA-1,mgf1-hash=SHA-1,salt-length=20"), valid),
					"RSA-PSS-SHA-1-MGF1-SHA-1-20", oidRSASSAPSS),
			},
		},
		{
			name: "RSA-PSS with SHA-256 and MGF1 with SHA-1",
			assets: []ftypes.CryptoAsset{
				signedCertificate("cert.pem", algorithmDescriptor(oidRSASSAPSS, "hash=SHA-256,mgf1-hash=SHA-1,salt-length=32"), valid),
			},
		},
		{
			name:   "RSA-PSS without parameters",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", oidRSASSAPSS, valid)},
		},
		{
			name:   "SHA-256 signature",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", oidSHA256WithRSA, valid)},
		},
		{
			name:   "RSA key below 2048 bits",
			assets: []ftypes.CryptoAsset{publicKey("key.pem", oidRSAEncryption, 2047, ftypes.CryptoKeyFormatPKIX)},
			want: []types.CryptoFinding{
				smallRSAKeyFinding(publicKey("key.pem", oidRSAEncryption, 2047, ftypes.CryptoKeyFormatPKIX)),
			},
		},
		{
			name:   "RSA-PSS key below 2048 bits",
			assets: []ftypes.CryptoAsset{publicKey("key.pem", oidRSASSAPSS, 1024, ftypes.CryptoKeyFormatPKIX)},
			want: []types.CryptoFinding{
				smallRSAKeyFinding(publicKey("key.pem", oidRSASSAPSS, 1024, ftypes.CryptoKeyFormatPKIX)),
			},
		},
		{
			name:   "RSA key of 2048 bits",
			assets: []ftypes.CryptoAsset{publicKey("key.pem", oidRSAEncryption, 2048, ftypes.CryptoKeyFormatPKIX)},
		},
		{
			name:   "RSA key of unknown size",
			assets: []ftypes.CryptoAsset{publicKey("key.pem", oidRSAEncryption, 0, ftypes.CryptoKeyFormatPKIX)},
		},
		{
			name:   "small key of another algorithm",
			assets: []ftypes.CryptoAsset{publicKey("key.pem", "1.2.840.10040.4.1", 1024, ftypes.CryptoKeyFormatPKIX)},
		},
		{
			name:   "small P-256 public key",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P256(), 230, ftypes.CryptoKeyTypePublic)},
			want: []types.CryptoFinding{
				finding("CRYPTO-0005", "Small EC private key", "CRITICAL", ecKey(t, elliptic.P256(), 230, ftypes.CryptoKeyTypePublic),
					types.CryptoEvidence{Curve: "P-256"}),
			},
		},
		{
			name:   "small P-384 public key",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P384(), 230, ftypes.CryptoKeyTypePublic)},
			want: []types.CryptoFinding{
				finding("CRYPTO-0005", "Small EC private key", "CRITICAL", ecKey(t, elliptic.P384(), 230, ftypes.CryptoKeyTypePublic),
					types.CryptoEvidence{Curve: "P-384"}),
			},
		},
		{
			name:   "small P-384 private key",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P384(), 230, ftypes.CryptoKeyTypePrivate)},
			want: []types.CryptoFinding{
				finding("CRYPTO-0005", "Small EC private key", "CRITICAL", ecKey(t, elliptic.P384(), 230, ftypes.CryptoKeyTypePrivate),
					types.CryptoEvidence{Curve: "P-384"}),
			},
		},
		{
			name:   "small P-521 public key",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P521(), 230, ftypes.CryptoKeyTypePublic)},
			want: []types.CryptoFinding{
				finding("CRYPTO-0005", "Small EC private key", "CRITICAL", ecKey(t, elliptic.P521(), 230, ftypes.CryptoKeyTypePublic),
					types.CryptoEvidence{Curve: "P-521"}),
			},
		},
		{
			name:   "P-384 key at the limit",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P384(), 255, ftypes.CryptoKeyTypePublic)},
			want: []types.CryptoFinding{
				finding("CRYPTO-0005", "Small EC private key", "CRITICAL", ecKey(t, elliptic.P384(), 255, ftypes.CryptoKeyTypePublic),
					types.CryptoEvidence{Curve: "P-384"}),
			},
		},
		{
			name:   "P-384 key just above the limit",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P384(), 256, ftypes.CryptoKeyTypePublic)},
		},
		{
			name:   "random P-384 key",
			assets: []ftypes.CryptoAsset{ecKey(t, elliptic.P384(), 0, ftypes.CryptoKeyTypePublic)},
		},
		{
			name:   "EC strength below 112 bits",
			assets: []ftypes.CryptoAsset{algorithm("key.pem", oidECPublicKey, "curve=P-192", new(80))},
			want: []types.CryptoFinding{
				finding("CRYPTO-0003", "Weak elliptic curve", "HIGH",
					algorithm("key.pem", oidECPublicKey, "curve=P-192", new(80)),
					types.CryptoEvidence{
						Curve:                  "P-192",
						ClassicalSecurityLevel: new(80),
					}),
			},
		},
		{
			name:   "EC strength of 112 bits",
			assets: []ftypes.CryptoAsset{algorithm("key.pem", oidECPublicKey, "curve=P-224", new(112))},
		},
		{
			name:   "EC strength unknown",
			assets: []ftypes.CryptoAsset{algorithm("key.pem", oidECPublicKey, "curve=secp256k1", nil)},
		},
		{
			name:   "weak algorithm other than EC",
			assets: []ftypes.CryptoAsset{algorithm("key.pem", oidRSAEncryption, "key-size=1024", new(80))},
		},
		{
			name:   "certificate expired before the evaluation time",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", oidSHA256WithRSA, now.Add(-time.Second))},
			want: []types.CryptoFinding{
				expiredFinding(certificate("cert.pem", oidSHA256WithRSA, now.Add(-time.Second))),
			},
		},
		{
			name:   "certificate expiring at the evaluation time",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", oidSHA256WithRSA, now)},
		},
		{
			name:   "certificate without an expiry",
			assets: []ftypes.CryptoAsset{certificate("cert.pem", oidSHA256WithRSA, time.Time{})},
		},
		{
			name: "certificate failing several checks",
			assets: []ftypes.CryptoAsset{
				certificate("cert.pem", "1.2.840.113549.1.1.5", now.Add(-time.Hour)),
				publicKey("cert.pem", oidRSAEncryption, 1024, ""),
			},
			want: []types.CryptoFinding{
				sha1Finding(certificate("cert.pem", "1.2.840.113549.1.1.5", now.Add(-time.Hour)), "RSA-PKCS1-1.5-SHA-1", "1.2.840.113549.1.1.5"),
				smallRSAKeyFinding(publicKey("cert.pem", oidRSAEncryption, 1024, "")),
				expiredFinding(certificate("cert.pem", "1.2.840.113549.1.1.5", now.Add(-time.Hour))),
			},
		},
		{
			name: "same key in a certificate, a PUBLIC KEY block and another file",
			assets: []ftypes.CryptoAsset{
				publicKey("b.pem", oidRSAEncryption, 1024, ftypes.CryptoKeyFormatPKIX),
				publicKey("a.pem", oidRSAEncryption, 1024, ftypes.CryptoKeyFormatPKIX),
				publicKey("a.pem", oidRSAEncryption, 1024, ""),
			},
			want: []types.CryptoFinding{
				smallRSAKeyFinding(publicKey("a.pem", oidRSAEncryption, 1024, "")),
				smallRSAKeyFinding(publicKey("a.pem", oidRSAEncryption, 1024, ftypes.CryptoKeyFormatPKIX)),
				smallRSAKeyFinding(publicKey("b.pem", oidRSAEncryption, 1024, ftypes.CryptoKeyFormatPKIX)),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanner.Scan(tt.assets, now)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMessage(t *testing.T) {
	tests := []struct {
		name    string
		finding types.CryptoFinding
		want    string
	}{
		{
			name: "SHA-1 signature",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0001",
				Evidence: types.CryptoEvidence{SignatureAlgorithm: "RSA-PKCS1-1.5-SHA-1"},
			},
			want: "Certificate is signed with RSA-PKCS1-1.5-SHA-1",
		},
		{
			name: "small RSA key",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0002",
				Evidence: types.CryptoEvidence{KeySize: 1024},
			},
			want: "RSA key is 1024 bits, less than 2048",
		},
		{
			name: "weak curve",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0003",
				Evidence: types.CryptoEvidence{Curve: "P-192", ClassicalSecurityLevel: new(96)},
			},
			want: "Curve P-192 gives 96 bits of security, less than 112",
		},
		{
			name: "weak curve without a name",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0003",
				Evidence: types.CryptoEvidence{ClassicalSecurityLevel: new(96)},
			},
			want: "Elliptic curve gives 96 bits of security, less than 112",
		},
		{
			name: "expired certificate",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0004",
				Evidence: types.CryptoEvidence{NotAfter: time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)},
			},
			want: "Certificate expired on 2024-03-01",
		},
		{
			name: "small EC private key",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0005",
				Evidence: types.CryptoEvidence{Curve: "P-256"},
			},
			want: "Private key of this P-256 key is at most 255 and can be recovered",
		},
		{
			name: "broken signature hash",
			finding: types.CryptoFinding{
				RuleID:   "CRYPTO-0006",
				Evidence: types.CryptoEvidence{SignatureAlgorithm: "RSA-PKCS1-1.5-MD5"},
			},
			want: "Certificate is signed with RSA-PKCS1-1.5-MD5",
		},
		{
			name:    "unknown rule",
			finding: types.CryptoFinding{RuleID: "CRYPTO-9999"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, scanner.Message(tt.finding))
		})
	}
}
