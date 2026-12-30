package types

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"

	"github.com/mitchellh/hashstructure/v2"
	"github.com/samber/lo"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/log"
)

// CryptoKind identifies the category of a cryptographic asset.
type CryptoKind string

const (
	// CryptoKindCertificate identifies a certificate asset.
	CryptoKindCertificate CryptoKind = "certificate"
	// CryptoKindKey identifies a cryptographic key asset.
	CryptoKindKey CryptoKind = "key"
	// CryptoKindAlgorithm identifies a cryptographic algorithm asset.
	CryptoKindAlgorithm CryptoKind = "algorithm"
)

// CryptoIdentityMethod identifies the canonical method used to identify an asset.
type CryptoIdentityMethod string

const (
	// CryptoMethodSHA256 identifies CryptoKindCertificate assets. The value is the lowercase SHA-256 digest of canonical X.509 DER, and parameters are empty.
	CryptoMethodSHA256 CryptoIdentityMethod = "sha256"
	// CryptoMethodSPKISHA256 identifies CryptoKindKey assets with CryptoKeyTypePublic or unencrypted CryptoKeyTypePrivate. The value is the lowercase SHA-256 digest of SubjectPublicKeyInfo DER, and parameters are empty.
	CryptoMethodSPKISHA256 CryptoIdentityMethod = "spki-sha256"
	// CryptoMethodEncryptedPKCS8SHA256 identifies opaque CryptoKindKey assets with CryptoKeyTypePrivate. The value is the lowercase SHA-256 digest of encrypted PKCS#8 DER, and parameters are empty.
	CryptoMethodEncryptedPKCS8SHA256 CryptoIdentityMethod = "encrypted-pkcs8-sha256"
	// CryptoMethodEncryptedRFC1423SHA256 identifies opaque CryptoKindKey assets with CryptoKeyTypePrivate. The value is the lowercase SHA-256 digest of canonical RFC 1423 encrypted PEM, including its label, headers, and ciphertext, and parameters are empty.
	CryptoMethodEncryptedRFC1423SHA256 CryptoIdentityMethod = "encrypted-rfc1423-sha256"
	// CryptoMethodOID identifies CryptoKindAlgorithm assets. The value is a canonical dotted-decimal OID, and parameters are empty or the canonical CryptoAlgorithmParameters encoding, such as key-size=2048, key-size=2048,subgroup-size=256 or curve=P-256, when needed to distinguish the algorithm asset.
	CryptoMethodOID CryptoIdentityMethod = "oid"
)

// CryptoIdentity is the method-specific portion of a CryptoAsset's identity; Kind and, for key assets, KeyType complete the identity represented by CryptoDescriptor.
type CryptoIdentity struct {
	Method     CryptoIdentityMethod `json:",omitempty"`
	Value      string               `json:",omitempty"`
	Parameters string               `json:",omitempty"`
}

// DigestIdentity identifies material by the SHA-256 digest of its canonical form. The
// method states which form that is.
func DigestIdentity(method CryptoIdentityMethod, canonical []byte) CryptoIdentity {
	digest := sha256.Sum256(canonical)
	return CryptoIdentity{
		Method: method,
		Value:  hex.EncodeToString(digest[:]),
	}
}

// CryptoEncoding identifies the outer encoding of source cryptographic data.
type CryptoEncoding string

const (
	// CryptoEncodingPEM identifies PEM encoding.
	CryptoEncodingPEM CryptoEncoding = "PEM"
	// CryptoEncodingDER identifies DER encoding.
	CryptoEncodingDER CryptoEncoding = "DER"
)

// CryptoKeystoreType identifies the keystore that source cryptographic data is stored in.
type CryptoKeystoreType string

const (
	// CryptoKeystorePKCS12 identifies a PKCS#12 keystore.
	CryptoKeystorePKCS12 CryptoKeystoreType = "PKCS#12"
	// CryptoKeystoreJKS identifies a JKS keystore.
	CryptoKeystoreJKS CryptoKeystoreType = "JKS"
)

// CryptoAssetInfo describes a format-neutral cryptographic asset. Its identity is derived
// from the material itself, so material found in several places has one description.
type CryptoAssetInfo struct {
	Kind     CryptoKind     `json:",omitempty"`
	KeyType  CryptoKeyType  `json:",omitempty"`
	Identity CryptoIdentity `json:",omitzero"`
	Name     string         `json:",omitempty"`

	Certificate   *CryptoCertificate   `json:",omitempty"`
	Key           *CryptoKey           `json:",omitempty"`
	Algorithm     *CryptoAlgorithm     `json:",omitempty"`
	Relationships []CryptoRelationship `json:",omitempty"`
}

// Descriptor returns the comparable identity projected from the asset.
func (a CryptoAssetInfo) Descriptor() CryptoDescriptor {
	return CryptoDescriptor{
		Kind:     a.Kind,
		KeyType:  a.KeyType,
		Identity: a.Identity,
	}
}

// Validate checks the intrinsic asset invariants.
func (a CryptoAssetInfo) Validate() error {
	descriptor := a.Descriptor()
	if err := descriptor.Validate(); err != nil {
		return xerrors.Errorf("validate descriptor: %w", err)
	}

	detailCount := lo.CountBy([]any{a.Certificate, a.Key, a.Algorithm}, lo.IsNotNil)
	if detailCount != 1 {
		return xerrors.Errorf("asset must contain exactly one detail, got %d", detailCount)
	}

	switch a.Kind {
	case CryptoKindCertificate:
		if a.Certificate == nil {
			return xerrors.Errorf("asset kind %q requires certificate details", a.Kind)
		}
		if err := a.validateCertificate(); err != nil {
			return xerrors.Errorf("validate certificate: %w", err)
		}
	case CryptoKindKey:
		if a.Key == nil {
			return xerrors.Errorf("asset kind %q requires key details", a.Kind)
		}
		if err := a.validateKey(); err != nil {
			return xerrors.Errorf("validate key: %w", err)
		}
	case CryptoKindAlgorithm:
		if a.Algorithm == nil {
			return xerrors.Errorf("asset kind %q requires algorithm details", a.Kind)
		}
		if err := a.validateAlgorithm(); err != nil {
			return xerrors.Errorf("validate algorithm: %w", err)
		}
	}

	for i, relationship := range a.Relationships {
		if err := relationship.validate(); err != nil {
			return xerrors.Errorf("validate relationship %d: %w", i, err)
		}
		if relationship.RelatedAsset == descriptor {
			return xerrors.Errorf("relationship %d refers to the source asset", i)
		}
	}
	return nil
}

// CompareCryptoAssets orders assets by identity, then by where they were found.
func CompareCryptoAssets(a, b CryptoAsset) int {
	return cmp.Or(
		a.Descriptor().Compare(b.Descriptor()),
		cmp.Compare(a.FilePath, b.FilePath),
		cmp.Compare(a.Layer.DiffID, b.Layer.DiffID),
		cmp.Compare(a.Format, b.Format),
	)
}

// Clone returns a deep copy of the description.
func (a CryptoAssetInfo) Clone() CryptoAssetInfo {
	clone := a
	clone.Relationships = slices.Clone(a.Relationships)
	if a.Certificate != nil {
		clone.Certificate = new(*a.Certificate)
		clone.Certificate.KeyUsage = slices.Clone(a.Certificate.KeyUsage)
		clone.Certificate.ExtendedKeyUsage = slices.Clone(a.Certificate.ExtendedKeyUsage)
		clone.Certificate.DNSNames = slices.Clone(a.Certificate.DNSNames)
		clone.Certificate.EmailAddresses = slices.Clone(a.Certificate.EmailAddresses)
		clone.Certificate.IPAddresses = slices.Clone(a.Certificate.IPAddresses)
		clone.Certificate.URIs = slices.Clone(a.Certificate.URIs)
	}
	if a.Key != nil {
		clone.Key = new(*a.Key)
	}
	if a.Algorithm != nil {
		clone.Algorithm = new(*a.Algorithm)
		if a.Algorithm.ClassicalSecurityLevel != nil {
			clone.Algorithm.ClassicalSecurityLevel = new(*a.Algorithm.ClassicalSecurityLevel)
		}
		if a.Algorithm.NISTQuantumSecurityLevel != nil {
			clone.Algorithm.NISTQuantumSecurityLevel = new(*a.Algorithm.NISTQuantumSecurityLevel)
		}
	}
	return clone
}

func (a CryptoAssetInfo) validateCertificate() error {
	if a.Certificate.Format != CryptoCertificateFormatX509 {
		return xerrors.Errorf("unknown certificate format %q", a.Certificate.Format)
	}
	if a.Certificate.MaxPathLen < 0 {
		return xerrors.Errorf("certificate path length must not be negative")
	}
	if a.Certificate.MaxPathLen != 0 && a.Certificate.MaxPathLenZero {
		return xerrors.Errorf("certificate path length zero flag requires zero path length")
	}
	return nil
}

func (a CryptoAssetInfo) validateKey() error {
	if a.Key.Size < 0 {
		return xerrors.Errorf("key size must not be negative")
	}
	encrypted := a.KeyType == CryptoKeyTypePrivate &&
		(a.Identity.Method == CryptoMethodEncryptedPKCS8SHA256 || a.Identity.Method == CryptoMethodEncryptedRFC1423SHA256)
	if a.Key.Encrypted != encrypted {
		return xerrors.Errorf("key encrypted flag does not match identification method %q", a.Identity.Method)
	}
	return nil
}

func (a CryptoAssetInfo) validateAlgorithm() error {
	switch a.Algorithm.Primitive {
	case CryptoPrimitiveUnknown, CryptoPrimitiveSignature, CryptoPrimitivePKE, CryptoPrimitiveKEM, CryptoPrimitiveKeyAgree:
	default:
		return xerrors.Errorf("unknown algorithm primitive %q", a.Algorithm.Primitive)
	}
	if level := a.Algorithm.ClassicalSecurityLevel; level != nil && *level <= 0 {
		return xerrors.Errorf("classical security level must be positive")
	}
	// NIST defines five categories, and the CycloneDX schema allows up to 6.
	if level := a.Algorithm.NISTQuantumSecurityLevel; level != nil && (*level < 0 || *level > 6) {
		return xerrors.Errorf("NIST quantum security level must be between 0 and 6")
	}
	return nil
}

// CryptoAsset is a described asset together with the file it was found in and the
// container it was stored in there.
type CryptoAsset struct {
	// AssetID identifies the asset within a report.
	AssetID string `json:",omitempty"`
	CryptoAssetInfo
	FilePath string `json:",omitempty"`
	// Format is empty for a key with no container of its own, such as the key of a certificate.
	Format CryptoKeyFormat `json:",omitempty"`
	// Encoding is empty for an algorithm and for a key with no container of its own.
	Encoding CryptoEncoding `json:",omitempty"`
	// Keystore is empty for material outside a keystore.
	Keystore CryptoKeystoreType `json:",omitempty"`
	// Layer is empty for a target that has no layers.
	Layer Layer `json:",omitzero"`
}

// Validate checks the asset invariants together with those of its description.
func (a CryptoAsset) Validate() error {
	if err := a.CryptoAssetInfo.Validate(); err != nil {
		return xerrors.Errorf("validate description: %w", err)
	}

	switch a.Format {
	case "", CryptoKeyFormatPKCS1, CryptoKeyFormatPKCS8, CryptoKeyFormatSEC1, CryptoKeyFormatPKIX:
	default:
		return xerrors.Errorf("unknown key container format %q", a.Format)
	}
	if a.Format != "" && a.Kind != CryptoKindKey {
		return xerrors.Errorf("asset kind %q has no key container", a.Kind)
	}

	switch a.Encoding {
	case "", CryptoEncodingPEM, CryptoEncodingDER:
	default:
		return xerrors.Errorf("unknown encoding %q", a.Encoding)
	}
	if a.Encoding != "" && a.Kind == CryptoKindAlgorithm {
		return xerrors.Errorf("asset kind %q has no encoded form", a.Kind)
	}
	if a.Encoding != "" && a.Kind == CryptoKindKey && a.Format == "" {
		return xerrors.Errorf("key without a container has no encoded form")
	}
	if a.Encoding == "" && (a.Kind == CryptoKindCertificate || a.Format != "") {
		return xerrors.Errorf("asset kind %q requires an encoding", a.Kind)
	}

	switch a.Keystore {
	case "", CryptoKeystorePKCS12, CryptoKeystoreJKS:
	default:
		return xerrors.Errorf("unknown keystore type %q", a.Keystore)
	}
	if a.Keystore != "" && a.Encoding != CryptoEncodingDER {
		return xerrors.Errorf("keystore %q requires %s encoding", a.Keystore, CryptoEncodingDER)
	}
	return nil
}

// Clone returns a deep copy of the asset.
func (a CryptoAsset) Clone() CryptoAsset {
	a.CryptoAssetInfo = a.CryptoAssetInfo.Clone()
	return a
}

// CryptoAssets is a list of cryptographic assets.
type CryptoAssets []CryptoAsset

// Finalize sets the ID of every asset and links key pairs.
func (assets CryptoAssets) Finalize() {
	assets.assignIDs()
	assets.linkKeyPairs()
}

func (assets CryptoAssets) assignIDs() {
	for i := range assets {
		assets[i].AssetID = assetID(assets[i])
	}
}

// linkKeyPairs points every private key at the public key derived from it, when both were
// found. An encrypted container is never linked, because its identity is the digest of the
// container and not of a SubjectPublicKeyInfo.
func (assets CryptoAssets) linkKeyPairs() {
	public := make(map[CryptoIdentity]CryptoDescriptor)
	for _, asset := range assets {
		if asset.Kind == CryptoKindKey && asset.KeyType == CryptoKeyTypePublic {
			public[asset.Identity] = asset.Descriptor()
		}
	}
	if len(public) == 0 {
		return
	}

	for i, asset := range assets {
		if asset.Kind != CryptoKindKey || asset.KeyType != CryptoKeyTypePrivate {
			continue
		}
		descriptor, found := public[asset.Identity]
		if !found {
			continue
		}
		assets[i].Relationships = append(assets[i].Relationships, CryptoRelationship{
			Type:         CryptoRelationshipCorrespondsTo,
			RelatedAsset: descriptor,
		})
	}
}

// assetID derives the ID from the descriptor, the file path and the format, so the same
// material found in different files gets different IDs.
func assetID(asset CryptoAsset) string {
	v := map[string]any{
		"descriptor": asset.Descriptor().String(),
		"filePath":   asset.FilePath,
		"format":     asset.Format,
	}
	hash, err := hashstructure.Hash(v, hashstructure.FormatV2, &hashstructure.HashOptions{
		ZeroNil:         true,
		IgnoreZeroValue: true,
	})
	if err != nil {
		log.Warn("Failed to calculate the cryptographic asset hash",
			log.String("asset", asset.Descriptor().String()), log.FilePath(asset.FilePath), log.Err(err))
	}
	return strconv.FormatUint(hash, 16)
}
