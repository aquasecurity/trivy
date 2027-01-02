package crypto_test

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/crypto"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

type keyFixtures struct {
	rsaPublic     *rsa.PublicKey
	ecdsaPublic   *ecdsa.PublicKey
	ed25519Public ed25519.PublicKey
	dsaPublic     *dsa.PublicKey
	mldsa44Public *mldsa.PublicKey
	mldsa87Public *mldsa.PublicKey
}

func TestDescribeKey(t *testing.T) {
	fixtures := newKeyFixtures(t)

	// The algorithm of an RSA key cannot be told apart from a signature algorithm by its
	// OID alone, so it carries an unknown primitive and no family.
	rsaAlgorithm := ftypes.CryptoAssetInfo{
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
	}
	ecAlgorithm := ftypes.CryptoAssetInfo{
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
	}
	ed25519Algorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "1.3.101.112",
		},
		Name: "Ed25519",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "EdDSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	dsaAlgorithm := ftypes.CryptoAssetInfo{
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
	}
	mldsa44Algorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "2.16.840.1.101.3.4.3.17",
		},
		Name: "ML-DSA-44",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "ML-DSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	mldsa87Algorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "2.16.840.1.101.3.4.3.19",
		},
		Name: "ML-DSA-87",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "ML-DSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}

	tests := []struct {
		name          string
		pub           any
		keyType       ftypes.CryptoKeyType
		wantKey       ftypes.CryptoAssetInfo
		wantAlgorithm ftypes.CryptoAssetInfo
	}{
		{
			name:    "RSA public key",
			pub:     fixtures.rsaPublic,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.rsaPublic),
				Name:     "RSA-2048 public key",
				Key: &ftypes.CryptoKey{
					Size: 2048,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: rsaAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: rsaAlgorithm,
		},
		{
			name:    "ECDSA public key",
			pub:     fixtures.ecdsaPublic,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.ecdsaPublic),
				Name:     "EC-P-256 public key",
				Key: &ftypes.CryptoKey{
					Size:  256,
					Curve: "P-256",
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: ecAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: ecAlgorithm,
		},
		{
			name:    "Ed25519 public key",
			pub:     fixtures.ed25519Public,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.ed25519Public),
				Name:     "Ed25519 public key",
				Key: &ftypes.CryptoKey{
					Size: 256,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: ed25519Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: ed25519Algorithm,
		},
		{
			// crypto/x509 parses a DSA key but cannot encode it, so the canonical form
			// comes from this package.
			name:    "DSA public key",
			pub:     fixtures.dsaPublic,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.dsaPublic),
				Name:     "DSA-2048 public key",
				Key: &ftypes.CryptoKey{
					Size: 2048,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: dsaAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: dsaAlgorithm,
		},
		{
			name:    "ML-DSA-44 public key",
			pub:     fixtures.mldsa44Public,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.mldsa44Public),
				Name:     "ML-DSA-44 public key",
				Key: &ftypes.CryptoKey{
					Size: 1312 * 8,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: mldsa44Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: mldsa44Algorithm,
		},
		{
			name:    "ML-DSA-87 public key",
			pub:     fixtures.mldsa87Public,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: spkiIdentity(t, fixtures.mldsa87Public),
				Name:     "ML-DSA-87 public key",
				Key: &ftypes.CryptoKey{
					Size: 2592 * 8,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: mldsa87Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: mldsa87Algorithm,
		},
		{
			// A private key is described through its public projection, so only the key
			// type tells the two apart.
			name:    "private key",
			pub:     fixtures.rsaPublic,
			keyType: ftypes.CryptoKeyTypePrivate,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePrivate,
				Identity: spkiIdentity(t, fixtures.rsaPublic),
				Name:     "RSA-2048 private key",
				Key: &ftypes.CryptoKey{
					Size: 2048,
				},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: rsaAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: rsaAlgorithm,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, algorithm, err := crypto.DescribeKey(tt.pub, tt.keyType)
			require.NoError(t, err)
			assert.Equal(t, tt.wantKey, key)
			assert.Equal(t, tt.wantAlgorithm, algorithm)

			require.NoError(t, key.Validate())
			require.NoError(t, algorithm.Validate())
		})
	}
}

func TestDescribeRawPublicKey(t *testing.T) {
	ed448 := marshalSPKI(t, asn1.ObjectIdentifier{1, 3, 101, 113}, make([]byte, 57))
	x448 := marshalSPKI(t, asn1.ObjectIdentifier{1, 3, 101, 111}, make([]byte, 56))
	fixtures := newKeyFixtures(t)
	rsaPSS := marshalSPKI(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10},
		stdx509.MarshalPKCS1PublicKey(fixtures.rsaPublic))
	mlkem768 := marshalSPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, make([]byte, 1184))
	slhdsaSHAKE256f := marshalSPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, make([]byte, 64))
	hashSLHDSASHA2128s := marshalSPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 35}, make([]byte, 32))
	sha256 := hashAlgorithmDER(t, oidSHA256, true)
	restrictedRSAPSS := marshalPSSSPKI(t, stdx509.MarshalPKCS1PublicKey(fixtures.rsaPublic), derSequence(t,
		derExplicit(t, 0, sha256),
		derExplicit(t, 1, mgf1DER(t, sha256)),
		derExplicit(t, 2, derValue(t, 32)),
	))
	defaultRSAPSS := marshalPSSSPKI(t, stdx509.MarshalPKCS1PublicKey(fixtures.rsaPublic), derSequence(t))
	md5RSAPSS := marshalPSSSPKI(t, stdx509.MarshalPKCS1PublicKey(fixtures.rsaPublic), derSequence(t,
		derExplicit(t, 0, hashAlgorithmDER(t, oidMD5, true)),
	))

	ed448Algorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "1.3.101.113",
		},
		Name: "Ed448",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "EdDSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	x448Algorithm := ftypes.CryptoAssetInfo{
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
	}
	rsaPSSAlgorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      "1.2.840.113549.1.1.10",
			Parameters: "key-size=2048",
		},
		Name: "RSA-PSS-2048",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "RSASSA-PSS",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	restrictedRSAPSSAlgorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      "1.2.840.113549.1.1.10",
			Parameters: "key-size=2048,hash=SHA-256,mgf1-hash=SHA-256,salt-length=32",
		},
		Name: "RSA-PSS-SHA-256-MGF1-SHA-256-32-2048",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "RSASSA-PSS",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	defaultRSAPSSAlgorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      "1.2.840.113549.1.1.10",
			Parameters: "key-size=2048,hash=SHA-1,mgf1-hash=SHA-1,salt-length=20",
		},
		Name: "RSA-PSS-SHA-1-MGF1-SHA-1-20-2048",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "RSASSA-PSS",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}

	mlkem768Algorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "2.16.840.1.101.3.4.4.2",
		},
		Name: "ML-KEM-768",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "ML-KEM",
			Primitive: ftypes.CryptoPrimitiveKEM,
		},
	}
	slhdsaSHAKE256fAlgorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "2.16.840.1.101.3.4.3.31",
		},
		Name: "SLH-DSA-SHAKE-256f",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "SLH-DSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}
	hashSLHDSASHA2128sAlgorithm := ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method: ftypes.CryptoMethodOID,
			Value:  "2.16.840.1.101.3.4.3.35",
		},
		Name: "HashSLH-DSA-SHA2-128s-SHA-256",
		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    "SLH-DSA",
			Primitive: ftypes.CryptoPrimitiveSignature,
		},
	}

	tests := []struct {
		name          string
		spki          []byte
		keyType       ftypes.CryptoKeyType
		wantKey       ftypes.CryptoAssetInfo
		wantAlgorithm ftypes.CryptoAssetInfo
		wantErr       string
	}{
		{
			name:    "Ed448 public key",
			spki:    ed448,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, ed448),
				Name:     "Ed448 public key",
				Key:      &ftypes.CryptoKey{Size: 456},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: ed448Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: ed448Algorithm,
		},
		{
			name:    "X448 private key",
			spki:    x448,
			keyType: ftypes.CryptoKeyTypePrivate,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePrivate,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, x448),
				Name:     "x448 private key",
				Key:      &ftypes.CryptoKey{Size: 448},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: x448Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: x448Algorithm,
		},
		{
			name:    "RSA-PSS public key",
			spki:    rsaPSS,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, rsaPSS),
				Name:     "RSA-PSS-2048 public key",
				Key:      &ftypes.CryptoKey{Size: 2048},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: rsaPSSAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: rsaPSSAlgorithm,
		},
		{
			name:    "ML-KEM-768 public key",
			spki:    mlkem768,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, mlkem768),
				Name:     "ML-KEM-768 public key",
				Key:      &ftypes.CryptoKey{Size: 1184 * 8},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: mlkem768Algorithm.Descriptor(),
				}},
			},
			wantAlgorithm: mlkem768Algorithm,
		},
		{
			name:    "SLH-DSA-SHAKE-256f public key",
			spki:    slhdsaSHAKE256f,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, slhdsaSHAKE256f),
				Name:     "SLH-DSA-SHAKE-256f public key",
				Key:      &ftypes.CryptoKey{Size: 64 * 8},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: slhdsaSHAKE256fAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: slhdsaSHAKE256fAlgorithm,
		},
		{
			name:    "HashSLH-DSA-SHA2-128s-SHA-256 public key",
			spki:    hashSLHDSASHA2128s,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, hashSLHDSASHA2128s),
				Name:     "HashSLH-DSA-SHA2-128s-SHA-256 public key",
				Key:      &ftypes.CryptoKey{Size: 32 * 8},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: hashSLHDSASHA2128sAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: hashSLHDSASHA2128sAlgorithm,
		},
		{
			name:    "ML-KEM-512 key of the wrong length",
			spki:    marshalSPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}, make([]byte, 799)),
			keyType: ftypes.CryptoKeyTypePublic,
			wantErr: "6392 bits instead of 6400",
		},
		{
			name:    "SLH-DSA key of the wrong length",
			spki:    marshalSPKI(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, make([]byte, 64)),
			keyType: ftypes.CryptoKeyTypePublic,
			wantErr: "512 bits instead of 256",
		},
		{
			name:    "RSA-PSS public key with parameters",
			spki:    restrictedRSAPSS,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, restrictedRSAPSS),
				Name:     "RSA-PSS-SHA-256-MGF1-SHA-256-32-2048 public key",
				Key:      &ftypes.CryptoKey{Size: 2048},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: restrictedRSAPSSAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: restrictedRSAPSSAlgorithm,
		},
		{
			// Empty parameters restrict the key to the defaults, unlike absent ones.
			name:    "RSA-PSS public key with empty parameters",
			spki:    defaultRSAPSS,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, defaultRSAPSS),
				Name:     "RSA-PSS-SHA-1-MGF1-SHA-1-20-2048 public key",
				Key:      &ftypes.CryptoKey{Size: 2048},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: defaultRSAPSSAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: defaultRSAPSSAlgorithm,
		},
		{
			name:    "RSA-PSS public key with parameters that cannot be read",
			spki:    md5RSAPSS,
			keyType: ftypes.CryptoKeyTypePublic,
			wantKey: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePublic,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, md5RSAPSS),
				Name:     "RSA-PSS-2048 public key",
				Key:      &ftypes.CryptoKey{Size: 2048},
				Relationships: []ftypes.CryptoRelationship{{
					Type:         ftypes.CryptoRelationshipUsedWith,
					RelatedAsset: rsaPSSAlgorithm.Descriptor(),
				}},
			},
			wantAlgorithm: rsaPSSAlgorithm,
		},
		{
			name:    "Ed448 key of the wrong length",
			spki:    marshalSPKI(t, asn1.ObjectIdentifier{1, 3, 101, 113}, []byte{1}),
			keyType: ftypes.CryptoKeyTypePublic,
			wantErr: "8 bits instead of 456",
		},
		{
			name:    "invalid subject public key info",
			spki:    []byte{0x30, 0x80},
			keyType: ftypes.CryptoKeyTypePublic,
			wantErr: "unmarshal subject public key info",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, algorithm, err := crypto.DescribeRawPublicKey(tt.spki, tt.keyType)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantKey, key)
			assert.Equal(t, tt.wantAlgorithm, algorithm)

			require.NoError(t, key.Validate())
			require.NoError(t, algorithm.Validate())
		})
	}
}

// TestDescribeRawPublicKeyIdentity checks that a key described from its encoded form is the
// same key DescribeKey reports for it, apart from the size and curve it cannot read.
func TestDescribeRawPublicKeyIdentity(t *testing.T) {
	fixtures := newKeyFixtures(t)

	tests := []struct {
		name string
		pub  any
	}{
		{
			// RSA carries NULL algorithm parameters.
			name: "RSA",
			pub:  fixtures.rsaPublic,
		},
		{
			name: "ECDSA",
			pub:  fixtures.ecdsaPublic,
		},
		{
			// Ed25519 carries no algorithm parameters.
			name: "Ed25519",
			pub:  fixtures.ed25519Public,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der, err := crypto.MarshalPublicKey(tt.pub)
			require.NoError(t, err)

			key, algorithm, err := crypto.DescribeRawPublicKey(der, ftypes.CryptoKeyTypePublic)
			require.NoError(t, err)
			parsedKey, parsedAlgorithm, err := crypto.DescribeKey(tt.pub, ftypes.CryptoKeyTypePublic)
			require.NoError(t, err)

			assert.Equal(t, parsedKey.Identity, key.Identity)
			assert.Equal(t, parsedAlgorithm.Identity.Value, algorithm.Identity.Value)

			require.NoError(t, key.Validate())
			require.NoError(t, algorithm.Validate())
		})
	}
}

func TestParseSubjectPublicKeyInfo(t *testing.T) {
	fixtures := newKeyFixtures(t)
	der, err := crypto.MarshalPublicKey(fixtures.ed25519Public)
	require.NoError(t, err)
	extraElement, err := asn1.Marshal(struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
		Extra            int
	}{
		Algorithm:        pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}},
		SubjectPublicKey: asn1.BitString{Bytes: []byte(fixtures.ed25519Public), BitLength: len(fixtures.ed25519Public) * 8},
		Extra:            1,
	})
	require.NoError(t, err)

	tests := []struct {
		name    string
		spki    []byte
		want    asn1.ObjectIdentifier
		wantErr string
	}{
		{
			name: "valid",
			spki: der,
			want: asn1.ObjectIdentifier{1, 3, 101, 112},
		},
		{
			name:    "empty",
			spki:    nil,
			wantErr: "unmarshal subject public key info",
		},
		{
			name:    "truncated",
			spki:    der[:len(der)-1],
			wantErr: "unmarshal subject public key info",
		},
		{
			name:    "trailing data",
			spki:    append(slices.Clone(der), 0x00),
			wantErr: "followed by 1 bytes",
		},
		{
			name:    "extra element",
			spki:    extraElement,
			wantErr: "does not round-trip",
		},
		{
			name:    "X25519 key of the wrong length",
			spki:    marshalSPKI(t, asn1.ObjectIdentifier{1, 3, 101, 110}, make([]byte, 31)),
			wantErr: "248 bits instead of 256",
		},
		{
			name:    "RSA-PSS key that is not an RSA public key",
			spki:    marshalSPKI(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, make([]byte, 270)),
			wantErr: "parse RSASSA-PSS public key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := crypto.ParseSubjectPublicKeyInfo(tt.spki)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDescribeEncryptedKey(t *testing.T) {
	container := []byte("encrypted container")

	tests := []struct {
		name   string
		method ftypes.CryptoIdentityMethod
		format ftypes.CryptoKeyFormat
		want   ftypes.CryptoAssetInfo
	}{
		{
			name:   "PKCS#8",
			method: ftypes.CryptoMethodEncryptedPKCS8SHA256,
			format: ftypes.CryptoKeyFormatPKCS8,
			want: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePrivate,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodEncryptedPKCS8SHA256, container),
				Name:     "Encrypted PKCS#8 private key",
				Key: &ftypes.CryptoKey{
					Encrypted: true,
				},
			},
		},
		{
			name:   "RFC 1423",
			method: ftypes.CryptoMethodEncryptedRFC1423SHA256,
			format: ftypes.CryptoKeyFormatPKCS1,
			want: ftypes.CryptoAssetInfo{
				Kind:     ftypes.CryptoKindKey,
				KeyType:  ftypes.CryptoKeyTypePrivate,
				Identity: ftypes.DigestIdentity(ftypes.CryptoMethodEncryptedRFC1423SHA256, container),
				Name:     "Encrypted PKCS#1 private key",
				Key: &ftypes.CryptoKey{
					Encrypted: true,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := crypto.DescribeEncryptedKey(tt.method, container, tt.format)
			assert.Equal(t, tt.want, got)
			require.NoError(t, got.Validate())
		})
	}
}

func TestDescribeKeyIdentity(t *testing.T) {
	fixtures := newKeyFixtures(t)

	public, _, err := crypto.DescribeKey(fixtures.rsaPublic, ftypes.CryptoKeyTypePublic)
	require.NoError(t, err)
	private, _, err := crypto.DescribeKey(fixtures.rsaPublic, ftypes.CryptoKeyTypePrivate)
	require.NoError(t, err)

	// The two are the same key material, and the key type is what keeps them apart.
	assert.Equal(t, public.Identity, private.Identity)
	assert.NotEqual(t, public.Descriptor(), private.Descriptor())
}

// TestMarshalPublicKey checks the encoding by reading the key back with crypto/x509, which
// parses every form produced here, including the DSA one it refuses to produce itself.
func TestMarshalPublicKey(t *testing.T) {
	fixtures := newKeyFixtures(t)

	tests := []struct {
		name    string
		pub     any
		wantErr string
	}{
		{
			name: "RSA",
			pub:  fixtures.rsaPublic,
		},
		{
			name: "ECDSA",
			pub:  fixtures.ecdsaPublic,
		},
		{
			name: "Ed25519",
			pub:  fixtures.ed25519Public,
		},
		{
			// The only key type encoded here rather than by crypto/x509.
			name: "DSA",
			pub:  fixtures.dsaPublic,
		},
		{
			name: "ML-DSA",
			pub:  fixtures.mldsa44Public,
		},
		{
			name:    "unsupported key type",
			pub:     "not a key",
			wantErr: "unsupported public key type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der, err := crypto.MarshalPublicKey(tt.pub)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			parsed, err := stdx509.ParsePKIXPublicKey(der)
			require.NoError(t, err)
			assert.Equal(t, tt.pub, parsed)
		})
	}
}

func newKeyFixtures(t *testing.T) keyFixtures {
	t.Helper()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ed25519Public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	return keyFixtures{
		rsaPublic:     &rsaKey.PublicKey,
		ecdsaPublic:   &ecdsaKey.PublicKey,
		ed25519Public: ed25519Public,
		mldsa44Public: mldsa44Key.PublicKey(),
		mldsa87Public: mldsa87Key.PublicKey(),
		dsaPublic: &dsa.PublicKey{
			Parameters: dsa.Parameters{
				// A 2048-bit p and a 256-bit q, so that (L, N) is a realistic pair.
				// The group is not a valid one, which nothing on this path checks.
				P: new(big.Int).Lsh(big.NewInt(1), 2047),
				Q: new(big.Int).Lsh(big.NewInt(1), 255),
				G: big.NewInt(2),
			},
			Y: big.NewInt(4),
		},
	}
}

func spkiIdentity(t *testing.T, pub any) ftypes.CryptoIdentity {
	t.Helper()

	der, err := crypto.MarshalPublicKey(pub)
	require.NoError(t, err)

	return ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, der)
}

// marshalSPKI encodes a SubjectPublicKeyInfo with the given algorithm OID and public key bytes.
func marshalSPKI(t *testing.T, oid asn1.ObjectIdentifier, publicKey []byte) []byte {
	t.Helper()

	der, err := asn1.Marshal(struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}{
		Algorithm:        pkix.AlgorithmIdentifier{Algorithm: oid},
		SubjectPublicKey: asn1.BitString{Bytes: publicKey, BitLength: len(publicKey) * 8},
	})
	require.NoError(t, err)
	return der
}

// marshalPSSSPKI encodes an RSASSA-PSS SubjectPublicKeyInfo with the given DER parameters.
func marshalPSSSPKI(t *testing.T, publicKey, parameters []byte) []byte {
	t.Helper()

	der, err := asn1.Marshal(struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}{
		Algorithm:        pssAlgorithm(parameters),
		SubjectPublicKey: asn1.BitString{Bytes: publicKey, BitLength: len(publicKey) * 8},
	})
	require.NoError(t, err)
	return der
}
