package scanner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/crypto"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/types"
)

var rules = []rule{
	{
		id:       "CRYPTO-0001",
		title:    "SHA-1 certificate signature",
		severity: dbTypes.SeverityMedium,
		kind:     ftypes.CryptoKindCertificate,
		match:    matchSignatureHash(hashesWithSHA1),
		message:  signatureMessage,
	},
	{
		id:       "CRYPTO-0002",
		title:    "Small RSA key",
		severity: dbTypes.SeverityHigh,
		kind:     ftypes.CryptoKindKey,
		match:    matchSmallRSAKey,
		message:  smallRSAKeyMessage,
	},
	{
		id:       "CRYPTO-0003",
		title:    "Weak elliptic curve",
		severity: dbTypes.SeverityHigh,
		kind:     ftypes.CryptoKindAlgorithm,
		match:    matchWeakCurve,
		message:  weakCurveMessage,
	},
	{
		id:       "CRYPTO-0004",
		title:    "Expired certificate",
		severity: dbTypes.SeverityMedium,
		kind:     ftypes.CryptoKindCertificate,
		match:    matchExpiredCertificate,
		message:  expiredCertificateMessage,
	},
	{
		id:       "CRYPTO-0005",
		title:    "Small EC private key",
		severity: dbTypes.SeverityCritical,
		kind:     ftypes.CryptoKindKey,
		match:    matchSmallECPrivateKey,
		message:  smallECPrivateKeyMessage,
	},
	{
		id:       "CRYPTO-0006",
		title:    "MD2, MD4 or MD5 certificate signature",
		severity: dbTypes.SeverityHigh,
		kind:     ftypes.CryptoKindCertificate,
		match:    matchSignatureHash(hashesWithBrokenHash),
		message:  signatureMessage,
	},
}

const (
	// oidRSAEncryption identifies the RSA key algorithm, defined by RFC 8017 appendix A.1.
	oidRSAEncryption = "1.2.840.113549.1.1.1"
	// oidRSASSAPSS identifies an RSA key restricted to RSASSA-PSS, defined by RFC 4055 section 1.2.
	oidRSASSAPSS = "1.2.840.113549.1.1.10"
	// oidECPublicKey identifies the elliptic curve key algorithm, defined by RFC 5480 section 2.1.1.
	oidECPublicKey = "1.2.840.10045.2.1"
)

const (
	// minRSAKeySize is the smallest RSA key size in bits that passes CRYPTO-0002.
	minRSAKeySize = 2048
	// minSecurityLevel is the smallest classical security level in bits that passes CRYPTO-0003.
	minSecurityLevel = 112
)

// sha1SignatureOIDs are the signature algorithms whose OID fixes SHA-1 as the hash.
var sha1SignatureOIDs = []string{
	"1.2.840.113549.1.1.5", // sha1WithRSAEncryption, RFC 3279 section 2.2.1
	"1.3.14.3.2.29",        // sha1WithRSAEncryption under the OIW arc
	"1.2.840.10040.4.3",    // dsa-with-sha1, RFC 3279 section 2.2.2
	"1.2.840.10045.4.1",    // ecdsa-with-SHA1, RFC 3279 section 2.2.3
}

// brokenSignatureHashOIDs are the signature algorithms that hash with MD2, MD4 or MD5.
var brokenSignatureHashOIDs = []string{
	"1.2.840.113549.1.1.2", // md2WithRSAEncryption, RFC 3279 section 2.2.1
	"1.2.840.113549.1.1.3", // md4WithRSAEncryption, RFC 2313 section 11
	"1.2.840.113549.1.1.4", // md5WithRSAEncryption, RFC 3279 section 2.2.1
}

// sha1HashName is the name of SHA-1 in the hash parameter of an RSASSA-PSS algorithm.
const sha1HashName = "SHA-1"

func matchSignatureHash(hashesWith func(ftypes.CryptoIdentity) bool) func(ftypes.CryptoAsset, time.Time) (types.CryptoEvidence, bool) {
	return func(asset ftypes.CryptoAsset, _ time.Time) (types.CryptoEvidence, bool) {
		signature, found := relatedAlgorithm(asset, ftypes.CryptoRelationshipSignedWith)
		if !found || !hashesWith(signature) {
			return types.CryptoEvidence{}, false
		}
		return types.CryptoEvidence{
			SignatureAlgorithm:    crypto.AlgorithmName(signature),
			SignatureAlgorithmOID: signature.Value,
		}, true
	}
}

// hashesWithBrokenHash reports whether a signature algorithm hashes with MD2, MD4 or MD5.
// RSASSA-PSS allows none of them, so only the OID is checked.
func hashesWithBrokenHash(signature ftypes.CryptoIdentity) bool {
	return slices.Contains(brokenSignatureHashOIDs, signature.Value)
}

// hashesWithSHA1 reports whether a signature algorithm hashes the message with SHA-1. An
// RSASSA-PSS signature names the hash in its parameters. The hash of MGF1 is not checked,
// because a SHA-1 collision forges a signature only through the hash of the message.
func hashesWithSHA1(signature ftypes.CryptoIdentity) bool {
	if signature.Value == oidRSASSAPSS {
		parameters, err := signature.AlgorithmParameters()
		return err == nil && parameters.PSS != nil && parameters.PSS.Hash == sha1HashName
	}
	return slices.Contains(sha1SignatureOIDs, signature.Value)
}

func matchSmallRSAKey(asset ftypes.CryptoAsset, _ time.Time) (types.CryptoEvidence, bool) {
	if asset.Key == nil || asset.Key.Size <= 0 || asset.Key.Size >= minRSAKeySize {
		return types.CryptoEvidence{}, false
	}
	algorithm, found := relatedAlgorithm(asset, ftypes.CryptoRelationshipUsedWith)
	if !found || (algorithm.Value != oidRSAEncryption && algorithm.Value != oidRSASSAPSS) {
		return types.CryptoEvidence{}, false
	}
	return types.CryptoEvidence{
		KeySize: asset.Key.Size,
	}, true
}

func matchWeakCurve(asset ftypes.CryptoAsset, _ time.Time) (types.CryptoEvidence, bool) {
	if asset.Algorithm == nil || asset.Identity.Method != ftypes.CryptoMethodOID ||
		asset.Identity.Value != oidECPublicKey {
		return types.CryptoEvidence{}, false
	}
	level := asset.Algorithm.ClassicalSecurityLevel
	if level == nil || *level >= minSecurityLevel {
		return types.CryptoEvidence{}, false
	}
	// The curve is only evidence, so a parse error is ignored.
	parameters, _ := asset.Identity.AlgorithmParameters()
	return types.CryptoEvidence{
		Curve:                  parameters.Curve,
		ClassicalSecurityLevel: new(*level),
	}, true
}

// maxSmallScalar is the largest private key value that counts as small.
// All 8 affected eMudhra keys used values up to 255.
// See https://bugzilla.mozilla.org/show_bug.cgi?id=2083449#c5
const maxSmallScalar = 255

var smallKeyCurves = []elliptic.Curve{
	elliptic.P256(),
	elliptic.P384(),
	elliptic.P521(),
}

// smallKeyIdentities maps a curve name to the identities of the public keys
// for the private keys from 1 to maxSmallScalar.
var smallKeyIdentities = sync.OnceValue(func() map[string]set.Set[string] {
	byCurve := make(map[string]set.Set[string], len(smallKeyCurves))
	for _, curve := range smallKeyCurves {
		params := curve.Params()
		// The private key is a big-endian integer of (BitSize+7)/8 bytes.
		scalar := make([]byte, (params.BitSize+7)/8)

		identities := set.New[string]()
		for k := 1; k <= maxSmallScalar; k++ {
			big.NewInt(int64(k)).FillBytes(scalar)
			priv, err := ecdsa.ParseRawPrivateKey(curve, scalar)
			if err != nil {
				continue
			}
			key, _, err := crypto.DescribeKey(&priv.PublicKey, ftypes.CryptoKeyTypePublic)
			if err != nil {
				continue
			}
			identities.Append(key.Identity.Value)
		}
		byCurve[params.Name] = identities
	}
	return byCurve
})

func matchSmallECPrivateKey(asset ftypes.CryptoAsset, _ time.Time) (types.CryptoEvidence, bool) {
	if asset.Key == nil || asset.Key.Curve == "" || asset.Identity.Method != ftypes.CryptoMethodSPKISHA256 {
		return types.CryptoEvidence{}, false
	}
	identities, found := smallKeyIdentities()[asset.Key.Curve]
	if !found || !identities.Contains(asset.Identity.Value) {
		return types.CryptoEvidence{}, false
	}
	return types.CryptoEvidence{Curve: asset.Key.Curve}, true
}

func matchExpiredCertificate(asset ftypes.CryptoAsset, now time.Time) (types.CryptoEvidence, bool) {
	if asset.Certificate == nil || asset.Certificate.NotAfter.IsZero() ||
		!asset.Certificate.NotAfter.Before(now) {
		return types.CryptoEvidence{}, false
	}
	return types.CryptoEvidence{
		NotAfter: asset.Certificate.NotAfter,
	}, true
}

func signatureMessage(e types.CryptoEvidence) string {
	return fmt.Sprintf("Certificate is signed with %s", e.SignatureAlgorithm)
}

func smallRSAKeyMessage(e types.CryptoEvidence) string {
	return fmt.Sprintf("RSA key is %d bits, less than %d", e.KeySize, minRSAKeySize)
}

func weakCurveMessage(e types.CryptoEvidence) string {
	curve := "Elliptic curve"
	if e.Curve != "" {
		curve = "Curve " + e.Curve
	}
	level := 0
	if e.ClassicalSecurityLevel != nil {
		level = *e.ClassicalSecurityLevel
	}
	return fmt.Sprintf("%s gives %d bits of security, less than %d", curve, level, minSecurityLevel)
}

func expiredCertificateMessage(e types.CryptoEvidence) string {
	return "Certificate expired on " + e.NotAfter.UTC().Format("2006-01-02")
}

func smallECPrivateKeyMessage(e types.CryptoEvidence) string {
	return fmt.Sprintf("Private key of this %s key is at most %d and can be recovered", e.Curve, maxSmallScalar)
}

// relatedAlgorithm returns the identity of the algorithm the asset has the given
// relationship with.
func relatedAlgorithm(asset ftypes.CryptoAsset, relationship ftypes.CryptoRelationshipType) (ftypes.CryptoIdentity, bool) {
	for _, r := range asset.Relationships {
		if r.Type == relationship && r.RelatedAsset.Kind == ftypes.CryptoKindAlgorithm &&
			r.RelatedAsset.Identity.Method == ftypes.CryptoMethodOID {
			return r.RelatedAsset.Identity, true
		}
	}
	return ftypes.CryptoIdentity{}, false
}
