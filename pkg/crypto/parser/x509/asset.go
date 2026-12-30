package x509

import (
	"cmp"
	stdx509 "crypto/x509"
	"encoding/asn1"
	"net"
	"net/url"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/crypto"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	xslices "github.com/aquasecurity/trivy/pkg/x/slices"
)

// describe describes a certificate, the algorithm it is signed with, the key it carries and
// the algorithm of that key.
func (cert certificate) describe(src origin) ([]ftypes.CryptoAsset, error) {
	// The full distinguished name is reported, because a certificate authority often
	// identifies itself by organization alone and carries no common name.
	subject := cert.Subject.String()

	info := ftypes.CryptoAssetInfo{
		Kind:     ftypes.CryptoKindCertificate,
		Identity: ftypes.DigestIdentity(ftypes.CryptoMethodSHA256, cert.Raw),
		Name:     cmp.Or(cert.Subject.CommonName, subject),

		Certificate: &ftypes.CryptoCertificate{
			Subject:          subject,
			Issuer:           cert.Issuer.String(),
			SerialNumber:     cert.SerialNumber.Text(16),
			NotBefore:        cert.NotBefore,
			NotAfter:         cert.NotAfter,
			Format:           ftypes.CryptoCertificateFormatX509,
			KeyUsage:         keyUsages(cert.KeyUsage),
			ExtendedKeyUsage: extendedKeyUsages(cert.Certificate),
			DNSNames:         cert.DNSNames,
			EmailAddresses:   cert.EmailAddresses,
			IPAddresses: xslices.Map(cert.IPAddresses, func(ip net.IP) string {
				return ip.String()
			}),
			URIs: xslices.Map(cert.URIs, func(u *url.URL) string {
				return u.String()
			}),
			BasicConstraintsValid: cert.BasicConstraintsValid,
			IsCA:                  cert.IsCA,
			// crypto/x509 reports -1 when basic constraints carry no path length,
			// which this model represents as an unset zero.
			MaxPathLen:     int64(max(cert.MaxPathLen, 0)),
			MaxPathLenZero: cert.MaxPathLenZero,
		},
	}

	signature := crypto.DescribeSignatureAlgorithm(cert.signatureAlgorithm)
	info.Relationships = append(info.Relationships, ftypes.CryptoRelationship{
		Type:         ftypes.CryptoRelationshipSignedWith,
		RelatedAsset: signature.Descriptor(),
	})
	// Nothing a certificate carries has a container of its own.
	related := []ftypes.CryptoAsset{{CryptoAssetInfo: signature}}

	key, keyAlgorithm, err := describeKey(cert.PublicKey, cert.RawSubjectPublicKeyInfo, ftypes.CryptoKeyTypePublic)
	if err != nil {
		return nil, xerrors.Errorf("describe certificate key: %w", err)
	}
	info.Relationships = append(info.Relationships, ftypes.CryptoRelationship{
		Type:         ftypes.CryptoRelationshipContains,
		RelatedAsset: key.Descriptor(),
	})
	related = append(related,
		ftypes.CryptoAsset{CryptoAssetInfo: key},
		ftypes.CryptoAsset{CryptoAssetInfo: keyAlgorithm},
	)

	asset := ftypes.CryptoAsset{
		CryptoAssetInfo: info,
		Encoding:        src.encoding,
		Keystore:        src.keystore,
	}
	return append([]ftypes.CryptoAsset{asset}, related...), nil
}

// describeKey describes a key. A key that crypto/x509 does not decode into a supported key
// is described from its SubjectPublicKeyInfo.
func describeKey(pub any, spki []byte, keyType ftypes.CryptoKeyType) (key, keyAlgorithm ftypes.CryptoAssetInfo, err error) {
	if !isSupportedPublicKey(pub) {
		return crypto.DescribeRawPublicKey(spki, keyType)
	}
	return crypto.DescribeKey(pub, keyType)
}

// describe describes a key as the key itself and the algorithm it belongs to.
func (k standaloneKey) describe(src origin) ([]ftypes.CryptoAsset, error) {
	key, keyAlgorithm, err := describeKey(k.publicKey, k.rawPublicKey, k.keyType)
	if err != nil {
		return nil, xerrors.Errorf("describe %s key: %w", k.keyType, err)
	}
	return []ftypes.CryptoAsset{
		{
			CryptoAssetInfo: key,
			Format:          k.keyFormat,
			Encoding:        src.encoding,
			Keystore:        src.keystore,
		},
		// An algorithm has no format or encoding.
		{CryptoAssetInfo: keyAlgorithm},
	}, nil
}

// describe describes an encrypted private key container.
func (k encryptedKey) describe(src origin) ([]ftypes.CryptoAsset, error) {
	key := crypto.DescribeEncryptedKey(k.method, k.canonical, k.keyFormat)
	return []ftypes.CryptoAsset{{
		CryptoAssetInfo: key,
		Format:          k.keyFormat,
		Encoding:        src.encoding,
		Keystore:        src.keystore,
	}}, nil
}

// describe describes the algorithm alone. An algorithm has no format or encoding, so the
// origin is not recorded.
func (a ecAlgorithm) describe(origin) ([]ftypes.CryptoAsset, error) {
	algorithm := crypto.DescribeAlgorithm(oidECPublicKey.String(), 0, 0, a.curve)
	return []ftypes.CryptoAsset{{CryptoAssetInfo: algorithm}}, nil
}

// keyUsageBits lists every RFC 5280 key usage bit. The order is fixed so that a
// certificate always reports its usages in the same order.
var keyUsageBits = []stdx509.KeyUsage{
	stdx509.KeyUsageDigitalSignature,
	stdx509.KeyUsageContentCommitment,
	stdx509.KeyUsageKeyEncipherment,
	stdx509.KeyUsageDataEncipherment,
	stdx509.KeyUsageKeyAgreement,
	stdx509.KeyUsageCertSign,
	stdx509.KeyUsageCRLSign,
	stdx509.KeyUsageEncipherOnly,
	stdx509.KeyUsageDecipherOnly,
}

// keyUsages names the bits set in usage. Each bit is named on its own because a
// combined mask is not a named constant.
func keyUsages(usage stdx509.KeyUsage) []string {
	var usages []string
	for _, bit := range keyUsageBits {
		if usage&bit != 0 {
			usages = append(usages, bit.String())
		}
	}
	return usages
}

// extendedKeyUsages reports recognized usages by name and the rest by OID, because a
// usage defined outside RFC 5280 has no name to report.
func extendedKeyUsages(cert *stdx509.Certificate) []string {
	usages := xslices.Map(cert.ExtKeyUsage, func(usage stdx509.ExtKeyUsage) string {
		return usage.String()
	})
	unknown := xslices.Map(cert.UnknownExtKeyUsage, func(oid asn1.ObjectIdentifier) string {
		return oid.String()
	})
	return append(usages, unknown...)
}
