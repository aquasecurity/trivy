package crypto

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	"golang.org/x/xerrors"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// DescribeKey describes a key and the algorithm it belongs to. A private key is described
// through its public projection, so it differs from a public key only in its key type.
// An error means the key cannot be encoded as SubjectPublicKeyInfo.
func DescribeKey(
	pub stdcrypto.PublicKey,
	keyType ftypes.CryptoKeyType,
) (key, keyAlgorithm ftypes.CryptoAssetInfo, err error) {
	identity, algorithmOID, err := publicKeyInfo(pub)
	if err != nil {
		return ftypes.CryptoAssetInfo{}, ftypes.CryptoAssetInfo{}, err
	}

	size, subgroupSize, curve := keyDetails(pub)
	keyAlgorithm = DescribeAlgorithm(algorithmOID, size, subgroupSize, curve)
	return describeKeyAsset(identity, keyAlgorithm, keyType, size, curve), keyAlgorithm, nil
}

// DescribeRawPublicKey describes a key from its SubjectPublicKeyInfo DER. The algorithm
// comes from the OID and the curve stays unset. The size is set when the OID fixes it, and
// for an RSASSA-PSS key it is the size of the modulus. The algorithm of an RSASSA-PSS key
// also carries the parameters that restrict the key, unless they are absent or cannot be
// read. The key is identified by the digest of the SubjectPublicKeyInfo.
func DescribeRawPublicKey(
	spki []byte,
	keyType ftypes.CryptoKeyType,
) (key, keyAlgorithm ftypes.CryptoAssetInfo, err error) {
	oid, parameters, err := parseSubjectPublicKeyInfo(spki)
	if err != nil {
		return ftypes.CryptoAssetInfo{}, ftypes.CryptoAssetInfo{}, err
	}

	identity := ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, spki)
	keyAlgorithm = describeAlgorithm(oid.String(), parameters)
	return describeKeyAsset(identity, keyAlgorithm, keyType, parameters.KeySize, ""), keyAlgorithm, nil
}

// fixedKeySizes holds the key size in bits for the algorithms whose OID fixes it. The size
// is the length of the encoded key, defined by these documents:
//   - Ed448 by the parameter b of RFC 8032, https://www.rfc-editor.org/rfc/rfc8032#section-5.2
//   - X25519 and X448 by RFC 7748, https://www.rfc-editor.org/rfc/rfc7748#section-5
//   - ML-KEM by FIPS 203, https://csrc.nist.gov/pubs/fips/203/final
//   - ML-DSA by FIPS 204, https://csrc.nist.gov/pubs/fips/204/final
//   - SLH-DSA and HashSLH-DSA as 2n by FIPS 205, https://csrc.nist.gov/pubs/fips/205/final
var fixedKeySizes = map[string]int{
	"1.3.101.110":             256,      // X25519
	"1.3.101.111":             448,      // X448
	"1.3.101.113":             456,      // Ed448
	"2.16.840.1.101.3.4.4.1":  800 * 8,  // ML-KEM-512
	"2.16.840.1.101.3.4.4.2":  1184 * 8, // ML-KEM-768
	"2.16.840.1.101.3.4.4.3":  1568 * 8, // ML-KEM-1024
	"2.16.840.1.101.3.4.3.17": 1312 * 8, // ML-DSA-44
	"2.16.840.1.101.3.4.3.18": 1952 * 8, // ML-DSA-65
	"2.16.840.1.101.3.4.3.19": 2592 * 8, // ML-DSA-87
	"2.16.840.1.101.3.4.3.20": 32 * 8,   // SLH-DSA-SHA2-128s
	"2.16.840.1.101.3.4.3.21": 32 * 8,   // SLH-DSA-SHA2-128f
	"2.16.840.1.101.3.4.3.22": 48 * 8,   // SLH-DSA-SHA2-192s
	"2.16.840.1.101.3.4.3.23": 48 * 8,   // SLH-DSA-SHA2-192f
	"2.16.840.1.101.3.4.3.24": 64 * 8,   // SLH-DSA-SHA2-256s
	"2.16.840.1.101.3.4.3.25": 64 * 8,   // SLH-DSA-SHA2-256f
	"2.16.840.1.101.3.4.3.26": 32 * 8,   // SLH-DSA-SHAKE-128s
	"2.16.840.1.101.3.4.3.27": 32 * 8,   // SLH-DSA-SHAKE-128f
	"2.16.840.1.101.3.4.3.28": 48 * 8,   // SLH-DSA-SHAKE-192s
	"2.16.840.1.101.3.4.3.29": 48 * 8,   // SLH-DSA-SHAKE-192f
	"2.16.840.1.101.3.4.3.30": 64 * 8,   // SLH-DSA-SHAKE-256s
	"2.16.840.1.101.3.4.3.31": 64 * 8,   // SLH-DSA-SHAKE-256f
	"2.16.840.1.101.3.4.3.35": 32 * 8,   // HashSLH-DSA-SHA2-128s-SHA-256
	"2.16.840.1.101.3.4.3.36": 32 * 8,   // HashSLH-DSA-SHA2-128f-SHA-256
	"2.16.840.1.101.3.4.3.37": 48 * 8,   // HashSLH-DSA-SHA2-192s-SHA-512
	"2.16.840.1.101.3.4.3.38": 48 * 8,   // HashSLH-DSA-SHA2-192f-SHA-512
	"2.16.840.1.101.3.4.3.39": 64 * 8,   // HashSLH-DSA-SHA2-256s-SHA-512
	"2.16.840.1.101.3.4.3.40": 64 * 8,   // HashSLH-DSA-SHA2-256f-SHA-512
	"2.16.840.1.101.3.4.3.41": 32 * 8,   // HashSLH-DSA-SHAKE-128s-SHAKE128
	"2.16.840.1.101.3.4.3.42": 32 * 8,   // HashSLH-DSA-SHAKE-128f-SHAKE128
	"2.16.840.1.101.3.4.3.43": 48 * 8,   // HashSLH-DSA-SHAKE-192s-SHAKE256
	"2.16.840.1.101.3.4.3.44": 48 * 8,   // HashSLH-DSA-SHAKE-192f-SHAKE256
	"2.16.840.1.101.3.4.3.45": 64 * 8,   // HashSLH-DSA-SHAKE-256s-SHAKE256
	"2.16.840.1.101.3.4.3.46": 64 * 8,   // HashSLH-DSA-SHAKE-256f-SHAKE256
}

// describeKeyAsset describes a public or private key whose identity is the digest of the
// SubjectPublicKeyInfo of the key or of its public projection.
func describeKeyAsset(
	identity ftypes.CryptoIdentity,
	keyAlgorithm ftypes.CryptoAssetInfo,
	keyType ftypes.CryptoKeyType,
	size int,
	curve string,
) ftypes.CryptoAssetInfo {
	return ftypes.CryptoAssetInfo{
		Kind:     ftypes.CryptoKindKey,
		KeyType:  keyType,
		Identity: identity,
		Name:     keyAlgorithm.Name + " " + string(keyType) + " key",

		Key: &ftypes.CryptoKey{
			Size:  size,
			Curve: curve,
		},
		Relationships: []ftypes.CryptoRelationship{{
			Type:         ftypes.CryptoRelationshipUsedWith,
			RelatedAsset: keyAlgorithm.Descriptor(),
		}},
	}
}

// DescribeEncryptedKey describes an encrypted private key container. Its algorithm, size
// and curve live inside the encrypted payload and stay unset.
func DescribeEncryptedKey(
	method ftypes.CryptoIdentityMethod,
	canonical []byte,
	format ftypes.CryptoKeyFormat,
) ftypes.CryptoAssetInfo {
	return ftypes.CryptoAssetInfo{
		Kind:     ftypes.CryptoKindKey,
		KeyType:  ftypes.CryptoKeyTypePrivate,
		Identity: ftypes.DigestIdentity(method, canonical),
		// The container states its format, and nothing else about the key is readable
		// without the passphrase.
		Name: "Encrypted " + string(format) + " private key",

		Key: &ftypes.CryptoKey{
			Encrypted: true,
		},
	}
}

// keyDetails reports the size in bits and the curve of a public key, and for DSA the
// subgroup size in bits.
func keyDetails(pub stdcrypto.PublicKey) (size, subgroupSize int, curve string) {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen(), 0, ""
	case *dsa.PublicKey:
		// L and N of FIPS 186, the bit lengths of the primes p and q.
		return pub.P.BitLen(), pub.Q.BitLen(), ""
	case *ecdsa.PublicKey:
		return pub.Curve.Params().BitSize, 0, pub.Curve.Params().Name
	case ed25519.PublicKey:
		// An Ed25519 key is the raw point, so its length is the key size in bytes.
		return len(pub) * 8, 0, ""
	case *mldsa.PublicKey:
		// An ML-DSA public key is a fixed-length encoding decided by the parameter set, so its
		// size is the length of that encoding.
		return pub.Parameters().PublicKeySize() * 8, 0, ""
	}
	return 0, 0, ""
}

// publicKeyInfo canonicalizes a key as PKIX SubjectPublicKeyInfo and reports the identity
// it yields together with the OID of its algorithm.
func publicKeyInfo(pub stdcrypto.PublicKey) (ftypes.CryptoIdentity, string, error) {
	der, err := MarshalPublicKey(pub)
	if err != nil {
		return ftypes.CryptoIdentity{}, "", xerrors.Errorf("marshal public key: %w", err)
	}

	// The OID is read from the encoding, because PublicKeyAlgorithm is an enumeration that
	// does not carry it.
	oid, err := ParseSubjectPublicKeyInfo(der)
	if err != nil {
		return ftypes.CryptoIdentity{}, "", xerrors.Errorf("read the algorithm of the encoded key: %w", err)
	}

	return ftypes.DigestIdentity(ftypes.CryptoMethodSPKISHA256, der), oid.String(), nil
}

var (
	// oidDSA identifies a DSA public key, defined by RFC 3279 section 2.3.2.
	// See https://datatracker.ietf.org/doc/html/rfc3279#section-2.3.2
	oidDSA = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}

	// oidRSASSAPSS identifies an RSA key restricted to RSASSA-PSS signatures, defined by
	// RFC 4055 section 1.2. The key itself is the PKCS#1 RSAPublicKey of rsaEncryption.
	// See https://datatracker.ietf.org/doc/html/rfc4055#section-1.2
	oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

// MarshalPublicKey encodes a public key as PKIX SubjectPublicKeyInfo, the canonical form a
// key is identified by. A DSA key is encoded here, because crypto/x509 parses that form but
// cannot produce it.
func MarshalPublicKey(pub stdcrypto.PublicKey) ([]byte, error) {
	if key, ok := pub.(*dsa.PublicKey); ok {
		return marshalDSAPublicKey(key)
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// marshalDSAPublicKey encodes a DSA public key the way RFC 3279 section 2.3.2 defines it:
// the domain parameters travel in the algorithm identifier, and the public value is a
// DER integer inside the bit string. crypto/x509 parses this form but cannot produce it.
// See https://datatracker.ietf.org/doc/html/rfc3279#section-2.3.2
func marshalDSAPublicKey(pub *dsa.PublicKey) ([]byte, error) {
	parameters, err := asn1.Marshal(struct {
		P, Q, G *big.Int
	}{pub.P, pub.Q, pub.G})
	if err != nil {
		return nil, xerrors.Errorf("marshal DSA parameters: %w", err)
	}

	value, err := asn1.Marshal(pub.Y)
	if err != nil {
		return nil, xerrors.Errorf("marshal DSA public value: %w", err)
	}

	der, err := asn1.Marshal(struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidDSA,
			Parameters: asn1.RawValue{FullBytes: parameters},
		},
		SubjectPublicKey: asn1.BitString{
			Bytes:     value,
			BitLength: len(value) * 8,
		},
	})
	if err != nil {
		return nil, xerrors.Errorf("marshal DSA subject public key info: %w", err)
	}
	return der, nil
}

// ParseSubjectPublicKeyInfo reads the algorithm OID out of SubjectPublicKeyInfo DER. A key
// of an algorithm whose OID fixes the key size is rejected when its length differs, and an
// RSASSA-PSS key is rejected when it is not a valid RSA public key.
func ParseSubjectPublicKeyInfo(der []byte) (asn1.ObjectIdentifier, error) {
	oid, _, err := parseSubjectPublicKeyInfo(der)
	return oid, err
}

// parseSubjectPublicKeyInfo reads the algorithm OID and the parameters of the algorithm out
// of SubjectPublicKeyInfo DER. The parameters hold the key size in bits, which is zero for a
// key whose size is not known without decoding it, and the RSASSA-PSS parameters of a key
// that states them in a form that can be read.
func parseSubjectPublicKeyInfo(der []byte) (asn1.ObjectIdentifier, ftypes.CryptoAlgorithmParameters, error) {
	var info struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.Errorf("unmarshal subject public key info: %w", err)
	}
	if len(rest) > 0 {
		return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.Errorf("subject public key info is followed by %d bytes", len(rest))
	}

	// The identity is the digest of these bytes, so a key written with extra elements would
	// get another identity than the same key without them. encoding/asn1 skips elements the
	// target struct does not declare, and re-encoding detects them.
	encoded, err := asn1.Marshal(info)
	if err != nil {
		return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.Errorf("marshal subject public key info: %w", err)
	}
	if !bytes.Equal(encoded, der) {
		return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.New("subject public key info does not round-trip")
	}

	oid := info.Algorithm.Algorithm
	if oid.Equal(oidRSASSAPSS) {
		pub, err := x509.ParsePKCS1PublicKey(info.SubjectPublicKey.RightAlign())
		if err != nil {
			return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.Errorf("parse RSASSA-PSS public key: %w", err)
		}
		parameters := ftypes.CryptoAlgorithmParameters{KeySize: pub.N.BitLen()}
		// A key without parameters may sign with any of them. Parameters that cannot be read
		// are left out the same way and do not reject the key.
		if pss, err := parsePSSParameters(info.Algorithm.Parameters.FullBytes); err == nil {
			parameters.PSS = pss
		}
		return oid, parameters, nil
	}
	size, ok := fixedKeySizes[oid.String()]
	if ok && info.SubjectPublicKey.BitLength != size {
		return nil, ftypes.CryptoAlgorithmParameters{}, xerrors.Errorf("%s key is %d bits instead of %d", oid, info.SubjectPublicKey.BitLength, size)
	}
	return oid, ftypes.CryptoAlgorithmParameters{KeySize: size}, nil
}
