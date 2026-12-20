package x509

import (
	"context"
	stdcrypto "crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"iter"
	"math/big"
	"slices"
	"unicode/utf8"

	"github.com/cloudflare/circl/dh/x448"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/aquasecurity/trivy/pkg/crypto"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/set"
)

// objectKind identifies the kind of parsed cryptographic object.
type objectKind uint8

const (
	// objectCertificate identifies an X.509 certificate.
	objectCertificate objectKind = iota + 1
	// objectPrivateKey identifies a private key projected to its public key.
	objectPrivateKey
	// objectPublicKey identifies a public key.
	objectPublicKey
	// objectEncryptedPrivateKey identifies an opaque encrypted private key.
	objectEncryptedPrivateKey
	// objectECAlgorithm identifies a certificate or key on an EC curve crypto/x509 does
	// not support. Only its algorithm is read.
	objectECAlgorithm
)

// encryptionFormat identifies the container format of an encrypted private key.
type encryptionFormat uint8

const (
	// encryptionFormatPKCS8 identifies an encrypted PKCS#8 container.
	encryptionFormatPKCS8 encryptionFormat = iota + 1
	// encryptionFormatRFC1423 identifies an RFC 1423 encrypted PEM container.
	encryptionFormatRFC1423
)

// certificate is a parsed certificate together with the OID of the algorithm it is signed
// with, which crypto/x509 reports as an enumeration that does not carry it.
type certificate struct {
	*stdx509.Certificate
	signatureOID string
}

// object carries the material of a parsed cryptographic object from parsing to description.
type object struct {
	// kind identifies the parsed object kind.
	kind objectKind
	// certificate contains the parsed certificate for objectCertificate.
	certificate certificate
	// publicKey contains a public key or the public projection of a private key.
	publicKey any
	// rawPublicKey contains the SubjectPublicKeyInfo DER of a public key whose algorithm
	// crypto/x509 does not decode into a supported key.
	rawPublicKey []byte
	// encrypted contains the canonical form an encrypted private-key container is identified by.
	encrypted []byte
	// encryption identifies the encrypted private-key container format.
	encryption encryptionFormat
	// curve names the curve of objectECAlgorithm.
	curve string
	// encoding identifies the source encoding.
	encoding ftypes.CryptoEncoding
	// keystore identifies the keystore the object is stored in.
	keystore ftypes.CryptoKeystoreType
	// keyFormat identifies the source key container format.
	keyFormat ftypes.CryptoKeyFormat
}

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

// pkcs1PrivateKey is an RSA private key in PKCS#1, as defined in RFC 8017.
type pkcs1PrivateKey struct {
	Version          int
	N                *big.Int
	E                int
	D, P, Q          *big.Int
	Dp               *big.Int               `asn1:"optional"`
	Dq               *big.Int               `asn1:"optional"`
	Qinv             *big.Int               `asn1:"optional"`
	AdditionalPrimes []pkcs1AdditionalPrime `asn1:"optional,omitempty"`
}

// pkcs1AdditionalPrime is a prime of a multi-prime RSA private key, with its CRT values.
type pkcs1AdditionalPrime struct {
	Prime, Exp, Coeff *big.Int
}

// pkcs8PrivateKey is a private key in PKCS#8, as defined in RFC 5208, without its
// optional attributes.
type pkcs8PrivateKey struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// ecPrivateKey is an EC private key in SEC 1, as defined in RFC 5915.
type ecPrivateKey struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

// subjectPublicKeyInfo is a public key in X.509, as defined in RFC 5280.
// See https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7
type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// rawCertificate is an X.509 certificate without the TBSCertificate fields after
// SubjectPublicKeyInfo. Only SubjectPublicKeyInfo is read. The other fields are not checked
// and stand in their places, so that a certificate without a signature fails to parse.
type rawCertificate struct {
	TBSCertificate struct {
		Version              int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber         asn1.RawValue
		Signature            asn1.RawValue
		Issuer               asn1.RawValue
		Validity             asn1.RawValue
		Subject              asn1.RawValue
		SubjectPublicKeyInfo asn1.RawValue
	}
	SignatureAlgorithm asn1.RawValue
	SignatureValue     asn1.BitString
}

var oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
var oidDSA = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}

// oidRSASSAPSS identifies an RSA key restricted to RSASSA-PSS signatures, defined by RFC 4055
// section 1.2.
// See https://www.rfc-editor.org/rfc/rfc4055#section-1.2
var oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// oidECPublicKey identifies an EC public key, defined by RFC 5480 section 2.1.1.
// See https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
var oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

// oidNamedCurveP192 identifies the curve P-192, which RFC 5480 section 2.1.1.1 names secp192r1.
// See https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1
var oidNamedCurveP192 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}

// p192Size is the length in bytes of a P-192 field element and of a P-192 private key.
const p192Size = 24

// p192Order is the order of the base point of P-192, given in SEC 2 section 2.2.2.
// See https://www.secg.org/sec2-v2.pdf
var p192Order, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831", 16)

var (
	errNotCryptographic  = errors.New("not cryptographic")
	errUnsupportedCrypto = errors.New("unsupported cryptographic object")
	errMalformedCrypto   = errors.New("malformed cryptographic object")
)

// Parse describes the cryptographic material a file carries as assets, each stating
// filePath and the container it was read from.
//
// Material that cannot be read is logged and skipped. An error means a parsed object
// could not be described.
//
// An asset is reported once for each container it was found in, and an asset with no
// container of its own, such as an algorithm, once per file.
func Parse(ctx context.Context, filePath string, content []byte) ([]ftypes.CryptoAsset, error) {
	ctx = log.WithContextPrefix(ctx, "x509")
	ctx = log.WithContextAttrs(ctx, log.FilePath(filePath))
	return describe(filePath, parse(ctx, content))
}

// describe describes objects as assets found in filePath, reporting each asset once per
// container format.
func describe(filePath string, objects iter.Seq[object]) ([]ftypes.CryptoAsset, error) {
	type assetKey struct {
		descriptor ftypes.CryptoDescriptor
		format     ftypes.CryptoKeyFormat
	}

	var assets []ftypes.CryptoAsset
	seen := set.New[assetKey]()
	for obj := range objects {
		described, err := objectToAssets(obj)
		if err != nil {
			return nil, err
		}
		for _, asset := range described {
			key := assetKey{
				descriptor: asset.Descriptor(),
				format:     asset.Format,
			}

			if seen.Contains(key) {
				continue
			}
			seen.Append(key)
			asset.FilePath = filePath
			assets = append(assets, asset)
		}
	}
	return assets, nil
}

// parse sniffs content because eligible extensions such as .crt, .cer, and .key do not reliably identify PEM or DER.
// It decodes PEM blocks first, then falls back to DER when no valid PEM block is found.
func parse(ctx context.Context, content []byte) iter.Seq[object] {
	return func(yield func(object) bool) {
		var decodedPEM, recognized bool
		// pem.Decode scans past malformed leading data and returns the next valid block.
		for rest := content; ; {
			block, next := pem.Decode(rest)
			if block == nil {
				break
			}
			decodedPEM = true
			rest = next

			obj, err := parsePEMBlock(block)
			if errors.Is(err, errNotCryptographic) {
				continue
			}
			recognized = true
			if err != nil {
				logParseError(ctx, err, log.String("pem_type", block.Type))
				continue
			}
			if !yield(obj) {
				return
			}
		}

		// A decoded PEM file is complete even when none of its blocks is supported.
		if decodedPEM {
			if !recognized {
				log.DebugContext(ctx, "No cryptographic object found")
			}
			return
		}

		// No PEM block was decoded, so try the whole file as DER.
		obj, err := parseDERObject(content)
		if err != nil {
			logParseError(ctx, err)
			return
		}
		obj.encoding = ftypes.CryptoEncodingDER
		yield(obj)
	}
}

// parsePEMBlock parses a supported PEM block and records its source encoding.
func parsePEMBlock(block *pem.Block) (object, error) {
	if block.Headers["Proc-Type"] == "4,ENCRYPTED" || block.Headers["DEK-Info"] != "" {
		obj, err := parseRFC1423EncryptedPrivateKey(block)
		if err != nil {
			return object{}, err
		}
		obj.encoding = ftypes.CryptoEncodingPEM
		return obj, nil
	}

	obj, err := parsePEMObject(block.Type, block.Bytes)
	if err != nil {
		return object{}, err
	}

	obj.encoding = ftypes.CryptoEncodingPEM
	return obj, nil
}

// parseRFC1423EncryptedPrivateKey validates an encrypted PEM block and retains only its canonical form.
func parseRFC1423EncryptedPrivateKey(block *pem.Block) (object, error) {
	if block.Headers["Proc-Type"] != "4,ENCRYPTED" || block.Headers["DEK-Info"] == "" || len(block.Bytes) == 0 {
		return object{}, errMalformedCrypto
	}

	var keyFormat ftypes.CryptoKeyFormat
	switch block.Type {
	case "PRIVATE KEY":
		keyFormat = ftypes.CryptoKeyFormatPKCS8
	case "RSA PRIVATE KEY":
		keyFormat = ftypes.CryptoKeyFormatPKCS1
	case "EC PRIVATE KEY":
		keyFormat = ftypes.CryptoKeyFormatSEC1
	default:
		return object{}, errUnsupportedCrypto
	}

	// Re-encoding normalizes header order, line endings, and Base64 wrapping.
	encoded := pem.EncodeToMemory(block)
	if encoded == nil {
		return object{}, errMalformedCrypto
	}
	return object{
		kind:       objectEncryptedPrivateKey,
		encrypted:  encoded,
		encryption: encryptionFormatRFC1423,
		keyFormat:  keyFormat,
	}, nil
}

func parsePEMObject(label string, der []byte) (object, error) {
	switch label {
	case "CERTIFICATE":
		return certificateObject(der)
	case "TRUSTED CERTIFICATE":
		return trustedCertificateObject(der)
	case "PRIVATE KEY":
		return pkcs8PrivateKeyObject(der)
	case "RSA PRIVATE KEY":
		return rsaPrivateKeyObject(der, ftypes.CryptoKeyFormatPKCS1)
	case "EC PRIVATE KEY":
		return ecPrivateKeyObject(der)
	case "PUBLIC KEY":
		return publicKeyObject(der)
	case "ENCRYPTED PRIVATE KEY":
		return encryptedPKCS8Object(der)
	case "CERTIFICATE REQUEST",
		"NEW CERTIFICATE REQUEST",
		"X509 CRL",
		"OPENSSH PRIVATE KEY",
		// TODO: describe this key as well. It holds a PKCS#1 public key, which
		// x509.ParsePKCS1PublicKey reads.
		"RSA PUBLIC KEY",
		"DSA PRIVATE KEY",
		"DSA PUBLIC KEY",
		"EC PARAMETERS",
		"DH PARAMETERS",
		"DSA PARAMETERS",
		"PKCS7",
		"PKCS12":
		return object{}, errUnsupportedCrypto
	default:
		return object{}, errNotCryptographic
	}
}

// privateKeyObject parses a private key and projects it to its public key.
func privateKeyObject[K any](der []byte, format ftypes.CryptoKeyFormat, parseKey func([]byte) (K, error)) (object, error) {
	privateKey, err := parseKey(der)
	if err != nil {
		return object{}, errMalformedCrypto
	}
	return privateKeyToObject(privateKey, format)
}

// pkcs8PrivateKeyObject parses a private key in PKCS#8 and projects it to its public key.
// A key on P-192 is described by its algorithm alone.
func pkcs8PrivateKeyObject(der []byte) (object, error) {
	var key pkcs8PrivateKey
	if _, err := asn1.Unmarshal(der, &key); err == nil {
		switch {
		case key.Algo.Algorithm.Equal(oidRSAEncryption):
			return rsaPrivateKeyObject(key.PrivateKey, ftypes.CryptoKeyFormatPKCS8)
		case key.Algo.Algorithm.Equal(oidRSASSAPSS):
			return rsaPSSPrivateKeyObject(key)
		case key.Algo.Algorithm.Equal(oidDSA):
			return dsaPrivateKeyObject(key.Algo.Parameters.FullBytes, key.PrivateKey)
		case key.Algo.Algorithm.Equal(oidECPublicKey) && isP192(key.Algo.Parameters.FullBytes):
			// The curve is stored in the outer AlgorithmIdentifier, so the key may omit it.
			if _, ok := parseP192PrivateKey(key.PrivateKey); !ok {
				return object{}, errMalformedCrypto
			}
			return p192AlgorithmObject(), nil
		}

		oid := key.Algo.Algorithm.String()
		if n, ok := slhdsaParameterSets[oid]; ok {
			return slhdsaPrivateKeyObject(key, n)
		}
		if scheme, ok := mlkemSchemes[oid]; ok {
			return mlkemPrivateKeyObject(key, scheme)
		}
		if scheme, ok := mldsaSchemes[oid]; ok {
			return mldsaPrivateKeyObject(key, scheme)
		}
		if derivePublicKey, ok := curvePublicKeys[oid]; ok {
			return curvePrivateKeyObject(key, derivePublicKey)
		}
	}
	return privateKeyObject(der, ftypes.CryptoKeyFormatPKCS8, stdx509.ParsePKCS8PrivateKey)
}

// slhdsaParameterSets holds the security parameter n in bytes of each SLH-DSA and
// HashSLH-DSA parameter set, given in FIPS 205 section 11.
// See https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
var slhdsaParameterSets = map[string]int{
	"2.16.840.1.101.3.4.3.20": 16, // SLH-DSA-SHA2-128s
	"2.16.840.1.101.3.4.3.21": 16, // SLH-DSA-SHA2-128f
	"2.16.840.1.101.3.4.3.22": 24, // SLH-DSA-SHA2-192s
	"2.16.840.1.101.3.4.3.23": 24, // SLH-DSA-SHA2-192f
	"2.16.840.1.101.3.4.3.24": 32, // SLH-DSA-SHA2-256s
	"2.16.840.1.101.3.4.3.25": 32, // SLH-DSA-SHA2-256f
	"2.16.840.1.101.3.4.3.26": 16, // SLH-DSA-SHAKE-128s
	"2.16.840.1.101.3.4.3.27": 16, // SLH-DSA-SHAKE-128f
	"2.16.840.1.101.3.4.3.28": 24, // SLH-DSA-SHAKE-192s
	"2.16.840.1.101.3.4.3.29": 24, // SLH-DSA-SHAKE-192f
	"2.16.840.1.101.3.4.3.30": 32, // SLH-DSA-SHAKE-256s
	"2.16.840.1.101.3.4.3.31": 32, // SLH-DSA-SHAKE-256f
	"2.16.840.1.101.3.4.3.35": 16, // HashSLH-DSA-SHA2-128s-SHA-256
	"2.16.840.1.101.3.4.3.36": 16, // HashSLH-DSA-SHA2-128f-SHA-256
	"2.16.840.1.101.3.4.3.37": 24, // HashSLH-DSA-SHA2-192s-SHA-512
	"2.16.840.1.101.3.4.3.38": 24, // HashSLH-DSA-SHA2-192f-SHA-512
	"2.16.840.1.101.3.4.3.39": 32, // HashSLH-DSA-SHA2-256s-SHA-512
	"2.16.840.1.101.3.4.3.40": 32, // HashSLH-DSA-SHA2-256f-SHA-512
	"2.16.840.1.101.3.4.3.41": 16, // HashSLH-DSA-SHAKE-128s-SHAKE128
	"2.16.840.1.101.3.4.3.42": 16, // HashSLH-DSA-SHAKE-128f-SHAKE128
	"2.16.840.1.101.3.4.3.43": 24, // HashSLH-DSA-SHAKE-192s-SHAKE256
	"2.16.840.1.101.3.4.3.44": 24, // HashSLH-DSA-SHAKE-192f-SHAKE256
	"2.16.840.1.101.3.4.3.45": 32, // HashSLH-DSA-SHAKE-256s-SHAKE256
	"2.16.840.1.101.3.4.3.46": 32, // HashSLH-DSA-SHAKE-256f-SHAKE256
}

// slhdsaPrivateKeyObject reads an SLH-DSA or HashSLH-DSA private key with the security
// parameter n and projects it to its public key.
// See https://www.rfc-editor.org/rfc/rfc9909#section-7
func slhdsaPrivateKeyObject(key pkcs8PrivateKey, n int) (object, error) {
	// RFC 9909 stores the key as raw bytes. It is 4n bytes long and ends with its public key
	// of 2n bytes.
	if len(key.Algo.Parameters.FullBytes) != 0 || len(key.PrivateKey) != 4*n {
		return object{}, errMalformedCrypto
	}
	return rawPrivateKeyObject(key.Algo, key.PrivateKey[2*n:])
}

var mlkemSchemes = map[string]kem.Scheme{
	"2.16.840.1.101.3.4.4.1": mlkem512.Scheme(),
	"2.16.840.1.101.3.4.4.2": mlkem768.Scheme(),
	"2.16.840.1.101.3.4.4.3": mlkem1024.Scheme(),
}

// mlkemPrivateKeyObject reads an ML-KEM private key in the forms of RFC 9935 and projects it
// to its encapsulation key.
// See https://www.rfc-editor.org/rfc/rfc9935#section-6
func mlkemPrivateKeyObject(key pkcs8PrivateKey, scheme kem.Scheme) (object, error) {
	if len(key.Algo.Parameters.FullBytes) != 0 {
		return object{}, errMalformedCrypto
	}
	privateKey, err := parseModuleLatticePrivateKey(key.PrivateKey, scheme.SeedSize(), scheme.PrivateKeySize())
	if err != nil {
		return object{}, err
	}

	var publicKey kem.PublicKey
	if privateKey.form == formSeed {
		publicKey, _ = scheme.DeriveKeyPair(privateKey.seed)
	} else {
		decapsulationKey, err := scheme.UnmarshalBinaryPrivateKey(privateKey.expanded)
		if err != nil {
			return object{}, errMalformedCrypto
		}
		publicKey = decapsulationKey.Public()
	}
	encoded, err := publicKey.MarshalBinary()
	if err != nil {
		return object{}, errMalformedCrypto
	}
	return rawPrivateKeyObject(key.Algo, encoded)
}

var mldsaSchemes = map[string]sign.Scheme{
	"2.16.840.1.101.3.4.3.17": mldsa44.Scheme(),
	"2.16.840.1.101.3.4.3.18": mldsa65.Scheme(),
	"2.16.840.1.101.3.4.3.19": mldsa87.Scheme(),
}

// mldsaPrivateKeyObject reads an ML-DSA private key in the forms of RFC 9881 and projects it
// to its public key.
// See https://www.rfc-editor.org/rfc/rfc9881#section-6
func mldsaPrivateKeyObject(key pkcs8PrivateKey, scheme sign.Scheme) (object, error) {
	if len(key.Algo.Parameters.FullBytes) != 0 {
		return object{}, errMalformedCrypto
	}
	privateKey, err := parseModuleLatticePrivateKey(key.PrivateKey, scheme.SeedSize(), scheme.PrivateKeySize())
	if err != nil {
		return object{}, err
	}

	var publicKey stdcrypto.PublicKey
	if privateKey.form == formExpanded {
		signer, err := scheme.UnmarshalBinaryPrivateKey(privateKey.expanded)
		if err != nil {
			return object{}, errMalformedCrypto
		}
		publicKey = signer.Public()
	} else {
		publicKey, _ = scheme.DeriveKey(privateKey.seed)
	}
	encoded, err := publicKey.(sign.PublicKey).MarshalBinary()
	if err != nil {
		return object{}, errMalformedCrypto
	}
	return rawPrivateKeyObject(key.Algo, encoded)
}

// curvePublicKeys holds the function that derives the public key of an X448 or Ed448 private
// key.
var curvePublicKeys = map[string]func(privateKey []byte) ([]byte, error){
	"1.3.101.111": x448PublicKey,  // X448
	"1.3.101.113": ed448PublicKey, // Ed448
}

// curvePrivateKeyObject reads an X448 or Ed448 private key in the CurvePrivateKey of RFC 8410
// and projects it to its public key.
// See https://www.rfc-editor.org/rfc/rfc8410#section-7
func curvePrivateKeyObject(key pkcs8PrivateKey, derivePublicKey func([]byte) ([]byte, error)) (object, error) {
	var privateKey []byte
	rest, err := asn1.Unmarshal(key.PrivateKey, &privateKey)
	if err != nil || len(rest) > 0 || len(key.Algo.Parameters.FullBytes) != 0 {
		return object{}, errMalformedCrypto
	}
	publicKey, err := derivePublicKey(privateKey)
	if err != nil {
		return object{}, err
	}
	return rawPrivateKeyObject(key.Algo, publicKey)
}

// x448PublicKey derives the public key of an X448 private key of 56 bytes.
// See https://www.rfc-editor.org/rfc/rfc7748#section-6.2
func x448PublicKey(privateKey []byte) ([]byte, error) {
	var secret, public x448.Key
	if len(privateKey) != len(secret) {
		return nil, errMalformedCrypto
	}
	copy(secret[:], privateKey)
	x448.KeyGen(&public, &secret)
	return public[:], nil
}

// ed448PublicKey derives the public key of an Ed448 private key of 57 bytes.
// See https://www.rfc-editor.org/rfc/rfc8032#section-5.2.5
func ed448PublicKey(privateKey []byte) ([]byte, error) {
	if len(privateKey) != ed448.SeedSize {
		return nil, errMalformedCrypto
	}
	return ed448.NewKeyFromSeed(privateKey).Public().(ed448.PublicKey), nil
}

// privateKeyForm identifies a form of a private key that holds a seed, an expanded key or both.
type privateKeyForm uint8

const (
	formSeed privateKeyForm = iota + 1
	formExpanded
	formBoth
)

// moduleLatticePrivateKey is an ML-KEM or ML-DSA private key in the CHOICE of RFC 9935 and
// RFC 9881.
type moduleLatticePrivateKey struct {
	form privateKeyForm
	// seed is nil when form is formExpanded.
	seed []byte
	// expanded is nil when form is formSeed.
	expanded []byte
}

func (k moduleLatticePrivateKey) lengthsMatch(seedSize, expandedSize int) bool {
	hasSeed := k.form == formSeed || k.form == formBoth
	hasExpanded := k.form == formExpanded || k.form == formBoth
	return (!hasSeed || len(k.seed) == seedSize) && (!hasExpanded || len(k.expanded) == expandedSize)
}

// parseModuleLatticePrivateKey reads a private key in the CHOICE that RFC 9881 and RFC 9935
// define, and checks the lengths of the seed and of the expanded key it holds. A form the
// RFCs do not define, such as a bare seed from their drafts, is unsupported.
//
//	PrivateKey ::= CHOICE {
//	  seed [0] IMPLICIT OCTET STRING,
//	  expandedKey OCTET STRING,
//	  both SEQUENCE {
//	    seed OCTET STRING,
//	    expandedKey OCTET STRING } }
func parseModuleLatticePrivateKey(der []byte, seedSize, expandedSize int) (moduleLatticePrivateKey, error) {
	if len(der) == 0 {
		return moduleLatticePrivateKey{}, errMalformedCrypto
	}
	// A bare seed or expanded key has no CHOICE and may start with a byte that looks like a
	// tag. A form of the RFCs is always longer than its content, so a key of exactly the
	// content length is bare.
	if len(der) == seedSize || len(der) == expandedSize {
		return moduleLatticePrivateKey{}, errUnsupportedCrypto
	}
	var key moduleLatticePrivateKey
	var seed, expanded cryptobyte.String
	var ok bool
	input := cryptobyte.String(der)
	switch seedTag := cryptobyte_asn1.Tag(0).ContextSpecific(); {
	case input.PeekASN1Tag(seedTag):
		key.form = formSeed
		ok = input.ReadASN1(&seed, seedTag)
	case input.PeekASN1Tag(cryptobyte_asn1.OCTET_STRING):
		key.form = formExpanded
		ok = input.ReadASN1(&expanded, cryptobyte_asn1.OCTET_STRING)
	case input.PeekASN1Tag(cryptobyte_asn1.SEQUENCE):
		key.form = formBoth
		var both cryptobyte.String
		ok = input.ReadASN1(&both, cryptobyte_asn1.SEQUENCE) &&
			both.ReadASN1(&seed, cryptobyte_asn1.OCTET_STRING) &&
			both.ReadASN1(&expanded, cryptobyte_asn1.OCTET_STRING) &&
			both.Empty()
	default:
		return moduleLatticePrivateKey{}, errUnsupportedCrypto
	}
	key.seed, key.expanded = seed, expanded
	if !ok || !input.Empty() || !key.lengthsMatch(seedSize, expandedSize) {
		return moduleLatticePrivateKey{}, errMalformedCrypto
	}
	return key, nil
}

// rawPrivateKeyObject is the object of a private key whose public key is kept as an encoded
// SubjectPublicKeyInfo under algorithm, parameters included.
func rawPrivateKeyObject(algorithm pkix.AlgorithmIdentifier, publicKey []byte) (object, error) {
	spki, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm:        algorithm,
		SubjectPublicKey: asn1.BitString{Bytes: publicKey, BitLength: 8 * len(publicKey)},
	})
	if err != nil {
		return object{}, errMalformedCrypto
	}
	return object{
		kind:         objectPrivateKey,
		rawPublicKey: spki,
		keyFormat:    ftypes.CryptoKeyFormatPKCS8,
	}, nil
}

// ecPrivateKeyObject parses an EC private key in SEC 1 and projects it to its public key.
// A key on P-192 is described by its algorithm alone.
func ecPrivateKeyObject(der []byte) (object, error) {
	obj, err := privateKeyObject(der, ftypes.CryptoKeyFormatSEC1, stdx509.ParseECPrivateKey)
	if !errors.Is(err, errMalformedCrypto) {
		return obj, err
	}
	// Bare SEC 1 must name the curve.
	if key, ok := parseP192PrivateKey(der); ok && key.NamedCurveOID != nil {
		return p192AlgorithmObject(), nil
	}
	return object{}, errMalformedCrypto
}

// parseP192PrivateKey parses a SEC 1 EC private key and reports whether it can be a P-192 key.
// The key must name P-192 or no curve, and be a valid scalar of at most 24 bytes. A key
// without a curve is accepted, because PKCS#8 names the curve in the algorithm identifier.
func parseP192PrivateKey(der []byte) (ecPrivateKey, bool) {
	var key ecPrivateKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil || len(rest) > 0 || key.Version != 1 {
		return ecPrivateKey{}, false
	}
	if key.NamedCurveOID != nil && !key.NamedCurveOID.Equal(oidNamedCurveP192) {
		return ecPrivateKey{}, false
	}
	if len(key.PrivateKey) == 0 || len(key.PrivateKey) > p192Size {
		return ecPrivateKey{}, false
	}
	if d := new(big.Int).SetBytes(key.PrivateKey); d.Sign() == 0 || d.Cmp(p192Order) >= 0 {
		return ecPrivateKey{}, false
	}
	return key, true
}

// isP192Certificate reports whether der is a certificate with a P-192 key, which crypto/x509
// rejects.
func isP192Certificate(der []byte) bool {
	var cert rawCertificate
	rest, err := asn1.Unmarshal(der, &cert)
	if err != nil || len(rest) > 0 {
		return false
	}
	return isP192PublicKey(cert.TBSCertificate.SubjectPublicKeyInfo.FullBytes)
}

// isP192PublicKey reports whether spki is a P-192 public key in SubjectPublicKeyInfo, which
// crypto/x509 does not decode.
func isP192PublicKey(spki []byte) bool {
	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(spki, &info)
	if err != nil || len(rest) > 0 {
		return false
	}
	if !info.Algorithm.Algorithm.Equal(oidECPublicKey) || !isP192(info.Algorithm.Parameters.FullBytes) {
		return false
	}
	return isP192Point(info.SubjectPublicKey)
}

// isP192 reports whether the parameters of an EC algorithm identifier name the curve P-192.
func isP192(parameters []byte) bool {
	var curve asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(parameters, &curve)
	return err == nil && len(rest) == 0 && curve.Equal(oidNamedCurveP192)
}

// isP192Point reports whether point has the length and the leading byte of a P-192 point
// in the uncompressed or the compressed form of SEC 1 section 2.3.3. RFC 5480 allows both
// forms, so the compressed one is accepted although crypto/x509 reads only the uncompressed
// one for the other curves. Whether the point lies on the curve is not checked.
// See https://www.secg.org/sec1-v2.pdf
func isP192Point(point asn1.BitString) bool {
	b := point.RightAlign()
	if point.BitLength%8 != 0 || len(b) == 0 {
		return false
	}
	switch b[0] {
	case 4:
		return len(b) == 1+2*p192Size
	case 2, 3:
		return len(b) == 1+p192Size
	}
	return false
}

// p192AlgorithmObject is the object of a certificate or key on P-192, which is described by
// its algorithm alone.
func p192AlgorithmObject() object {
	return object{
		kind:  objectECAlgorithm,
		curve: "P-192",
	}
}

// rsaPrivateKeyObject reads an RSA private key in PKCS#1 and projects it to its public key.
func rsaPrivateKeyObject(der []byte, format ftypes.CryptoKeyFormat) (object, error) {
	publicKey, err := parseRSAPrivateKey(der)
	if err != nil {
		return object{}, err
	}
	return object{
		kind:      objectPrivateKey,
		publicKey: publicKey,
		keyFormat: format,
	}, nil
}

// rsaPSSPrivateKeyObject reads an RSASSA-PSS private key in PKCS#8, which holds a PKCS#1
// key, and projects it to its public key. The public key keeps the algorithm identifier of
// the private key with its parameters, because the identity of the key is taken over that
// encoding.
func rsaPSSPrivateKeyObject(key pkcs8PrivateKey) (object, error) {
	publicKey, err := parseRSAPrivateKey(key.PrivateKey)
	if err != nil {
		return object{}, err
	}
	obj, err := rawPrivateKeyObject(key.Algo, stdx509.MarshalPKCS1PublicKey(publicKey))
	if err != nil {
		return object{}, err
	}
	// The key is described from this encoding, which rejects a public exponent over 2^31-1
	// that a private key may carry.
	if _, err := crypto.ParseSubjectPublicKeyInfo(obj.rawPublicKey); err != nil {
		return object{}, errMalformedCrypto
	}
	return obj, nil
}

// parseRSAPrivateKey reads an RSA private key in PKCS#1 and returns its public key. It
// checks the structure of the key but not its math, because crypto/x509 validates a key
// with arithmetic whose cost grows with the size of its values, and a crafted key picks
// them freely.
func parseRSAPrivateKey(der []byte) (*rsa.PublicKey, error) {
	var key pkcs1PrivateKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil || len(rest) > 0 {
		return nil, errMalformedCrypto
	}
	if key.Version < 0 || key.Version > 1 || key.E <= 0 {
		return nil, errMalformedCrypto
	}
	for _, v := range []*big.Int{key.N, key.D, key.P, key.Q} {
		if v.Sign() <= 0 {
			return nil, errMalformedCrypto
		}
	}
	for _, v := range []*big.Int{key.Dp, key.Dq, key.Qinv} {
		if v != nil && v.Sign() <= 0 {
			return nil, errMalformedCrypto
		}
	}
	for _, p := range key.AdditionalPrimes {
		if p.Prime.Sign() <= 0 {
			return nil, errMalformedCrypto
		}
	}
	return &rsa.PublicKey{N: key.N, E: key.E}, nil
}

// dsaPrivateKeyObject reads Dss-Parms from RFC 3279 section 2.3.2 and derives the public key from x.
func dsaPrivateKeyObject(parameters, der []byte) (object, error) {
	var params struct {
		P, Q, G  *big.Int
		Trailing asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(parameters, &params); err != nil || len(params.Trailing.FullBytes) != 0 {
		return object{}, errMalformedCrypto
	}
	if params.P.Sign() <= 0 || params.Q.Sign() <= 0 || params.G.Sign() <= 0 {
		return object{}, errMalformedCrypto
	}
	// Bound the cost of exponentiation by the largest FFC pair in NIST SP 800-57 Part 1 Rev. 5, Table 2.
	if params.P.BitLen() > 15360 || params.Q.BitLen() > 512 {
		return object{}, errUnsupportedCrypto
	}
	var x *big.Int
	rest, err := asn1.Unmarshal(der, &x)
	if err != nil || len(rest) != 0 || x.Sign() <= 0 || x.Cmp(params.Q) >= 0 {
		return object{}, errMalformedCrypto
	}
	return object{
		kind: objectPrivateKey,
		publicKey: &dsa.PublicKey{
			Parameters: dsa.Parameters{P: params.P, Q: params.Q, G: params.G},
			Y:          new(big.Int).Exp(params.G, x, params.P),
		},
		keyFormat: ftypes.CryptoKeyFormatPKCS8,
	}, nil
}

func parseDERObject(der []byte) (object, error) {
	// The target ASN.1 DER structures have no common outer discriminator, so try their schema-specific parsers in order.
	if obj, err := certificateObject(der); err == nil {
		return obj, nil
	}

	if obj, err := rsaPrivateKeyObject(der, ftypes.CryptoKeyFormatPKCS1); err == nil {
		return obj, nil
	}

	if obj, err := pkcs8PrivateKeyObject(der); !errors.Is(err, errMalformedCrypto) {
		return obj, err
	}

	if obj, err := ecPrivateKeyObject(der); !errors.Is(err, errMalformedCrypto) {
		return obj, err
	}

	if obj, err := publicKeyObject(der); err == nil {
		return obj, nil
	}

	if obj, err := encryptedPKCS8Object(der); err == nil {
		return obj, nil
	}

	if _, err := stdx509.ParseCertificateRequest(der); err == nil {
		return object{}, errUnsupportedCrypto
	}
	if _, err := stdx509.ParseRevocationList(der); err == nil {
		return object{}, errUnsupportedCrypto
	}

	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err == nil && len(rest) == 0 && raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence && raw.IsCompound {
		return object{}, errUnsupportedCrypto
	}
	if len(der) > 0 && der[0] == byte(asn1.TagSequence)|0x20 {
		return object{}, errMalformedCrypto
	}
	return object{}, errNotCryptographic
}

// certificateObject parses a certificate and reads the OID of its signature algorithm out
// of the encoded algorithm identifier.
func certificateObject(der []byte) (object, error) {
	parsed, err := stdx509.ParseCertificate(der)
	if err != nil {
		if isP192Certificate(der) {
			return p192AlgorithmObject(), nil
		}
		return object{}, errMalformedCrypto
	}

	// The OID is read from the encoding because crypto/x509 reports the algorithm as an
	// enumeration, and an algorithm it does not recognize collapses into a single unknown
	// value.
	var signature pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(parsed.RawSignatureAlgorithm, &signature); err != nil {
		return object{}, errMalformedCrypto
	}

	// crypto/x509 checks the encoding only of a key it decodes, and any other key is
	// described from its encoding later.
	if !isSupportedPublicKey(parsed.PublicKey) {
		if _, err := crypto.ParseSubjectPublicKeyInfo(parsed.RawSubjectPublicKeyInfo); err != nil {
			return object{}, errMalformedCrypto
		}
	}

	return object{
		kind: objectCertificate,
		certificate: certificate{
			Certificate:  parsed,
			signatureOID: signature.Algorithm.String(),
		},
	}, nil
}

// trustedCertificateObject parses a TRUSTED CERTIFICATE PEM block, which holds an X.509
// certificate optionally followed by OpenSSL trust settings (X509_CERT_AUX). Only the
// leading certificate is described.
func trustedCertificateObject(der []byte) (object, error) {
	input := cryptobyte.String(der)
	var cert cryptobyte.String
	if !input.ReadASN1Element(&cert, cryptobyte_asn1.SEQUENCE) {
		return object{}, errMalformedCrypto
	}
	if !input.Empty() && !isValidCertAux(input) {
		return object{}, errMalformedCrypto
	}
	return certificateObject(cert)
}

// isValidCertAux reports whether der is a single OpenSSL X509_CERT_AUX structure:
//
//	CertAux ::= SEQUENCE {
//	  trust  SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
//	  reject [0] IMPLICIT SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
//	  alias  UTF8String OPTIONAL,
//	  keyid  OCTET STRING OPTIONAL,
//	  other  [1] IMPLICIT SEQUENCE OF AlgorithmIdentifier OPTIONAL }
//
// See https://github.com/openssl/openssl/blob/master/crypto/x509/x_x509a.c
func isValidCertAux(der []byte) bool {
	input := cryptobyte.String(der)
	var aux cryptobyte.String
	if !input.ReadASN1(&aux, cryptobyte_asn1.SEQUENCE) || !input.Empty() {
		return false
	}
	if aux.PeekASN1Tag(cryptobyte_asn1.SEQUENCE) {
		var trust cryptobyte.String
		if !aux.ReadASN1(&trust, cryptobyte_asn1.SEQUENCE) || !readOIDSequence(trust) {
			return false
		}
	}
	if rejectTag := cryptobyte_asn1.Tag(0).ContextSpecific().Constructed(); aux.PeekASN1Tag(rejectTag) {
		var reject cryptobyte.String
		if !aux.ReadASN1(&reject, rejectTag) || !readOIDSequence(reject) {
			return false
		}
	}
	if aux.PeekASN1Tag(cryptobyte_asn1.UTF8String) {
		var alias cryptobyte.String
		if !aux.ReadASN1(&alias, cryptobyte_asn1.UTF8String) || !utf8.Valid(alias) {
			return false
		}
	}
	if aux.PeekASN1Tag(cryptobyte_asn1.OCTET_STRING) {
		if !aux.SkipASN1(cryptobyte_asn1.OCTET_STRING) {
			return false
		}
	}
	if otherTag := cryptobyte_asn1.Tag(1).ContextSpecific().Constructed(); aux.PeekASN1Tag(otherTag) {
		var other cryptobyte.String
		if !aux.ReadASN1(&other, otherTag) || !readAlgorithmIdentifierSequence(other) {
			return false
		}
	}
	return aux.Empty()
}

func readOIDSequence(s cryptobyte.String) bool {
	for !s.Empty() {
		var oid asn1.ObjectIdentifier
		if !s.ReadASN1ObjectIdentifier(&oid) {
			return false
		}
	}
	return true
}

func readAlgorithmIdentifierSequence(s cryptobyte.String) bool {
	for !s.Empty() {
		var alg cryptobyte.String
		var oid asn1.ObjectIdentifier
		if !s.ReadASN1(&alg, cryptobyte_asn1.SEQUENCE) || !alg.ReadASN1ObjectIdentifier(&oid) {
			return false
		}
		if !alg.Empty() {
			var params cryptobyte.String
			var tag cryptobyte_asn1.Tag
			if !alg.ReadAnyASN1Element(&params, &tag) || !alg.Empty() {
				return false
			}
		}
	}
	return true
}

// privateKeyToObject converts a private key to an object containing its public projection.
func privateKeyToObject(privateKey any, format ftypes.CryptoKeyFormat) (object, error) {
	key, ok := privateKey.(interface{ Public() stdcrypto.PublicKey })
	if !ok {
		return object{}, errUnsupportedCrypto
	}
	publicKey := key.Public()
	if isSupportedPublicKey(publicKey) {
		return object{
			kind:      objectPrivateKey,
			publicKey: publicKey,
			keyFormat: format,
		}, nil
	}
	spki, err := stdx509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return object{}, errUnsupportedCrypto
	}
	return object{
		kind:         objectPrivateKey,
		rawPublicKey: spki,
		keyFormat:    format,
	}, nil
}

// decodedKeyAlgorithms lists the key algorithms crypto/x509 decodes. It mirrors
// parsePublicKey in crypto/x509 and needs updating when that function learns a new OID.
var decodedKeyAlgorithms = []asn1.ObjectIdentifier{
	oidRSAEncryption,
	oidDSA,
	oidECPublicKey,                    // EC
	{1, 3, 101, 110},                  // X25519
	{1, 3, 101, 112},                  // Ed25519
	{2, 16, 840, 1, 101, 3, 4, 3, 17}, // ML-DSA-44
	{2, 16, 840, 1, 101, 3, 4, 3, 18}, // ML-DSA-65
	{2, 16, 840, 1, 101, 3, 4, 3, 19}, // ML-DSA-87
}

// publicKeyObject parses a public key in PKIX SubjectPublicKeyInfo. A key crypto/x509 does
// not decode into a supported key is kept in its encoded form, the same way as in a
// certificate. A key of an algorithm it decodes is malformed when decoding fails.
func publicKeyObject(der []byte) (object, error) {
	publicKey, parseErr := stdx509.ParsePKIXPublicKey(der)
	if parseErr == nil && isSupportedPublicKey(publicKey) {
		return object{
			kind:      objectPublicKey,
			publicKey: publicKey,
			keyFormat: ftypes.CryptoKeyFormatPKIX,
		}, nil
	}
	if isP192PublicKey(der) {
		return p192AlgorithmObject(), nil
	}

	oid, err := crypto.ParseSubjectPublicKeyInfo(der)
	if err != nil {
		return object{}, errMalformedCrypto
	}
	// A key of an algorithm crypto/x509 decodes is malformed only when decoding failed. An
	// X25519 key decodes into a key that is not supported and is kept in its encoded form.
	if parseErr != nil && slices.ContainsFunc(decodedKeyAlgorithms, oid.Equal) {
		return object{}, errMalformedCrypto
	}
	return object{
		kind:         objectPublicKey,
		rawPublicKey: der,
		keyFormat:    ftypes.CryptoKeyFormatPKIX,
	}, nil
}

// encryptedPKCS8Object validates only the opaque envelope and retains the DER it was read from.
func encryptedPKCS8Object(der []byte) (object, error) {
	var encrypted encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &encrypted)
	if err != nil || len(rest) != 0 || len(encrypted.Algorithm.Algorithm) == 0 || len(encrypted.EncryptedData) == 0 {
		return object{}, errMalformedCrypto
	}
	return object{
		kind:       objectEncryptedPrivateKey,
		encrypted:  der,
		encryption: encryptionFormatPKCS8,
		keyFormat:  ftypes.CryptoKeyFormatPKCS8,
	}, nil
}

func isSupportedPublicKey(key any) bool {
	switch key.(type) {
	case *rsa.PublicKey, *dsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
		return true
	default:
		return false
	}
}

func logParseError(ctx context.Context, err error, attrs ...any) {
	switch {
	case errors.Is(err, errUnsupportedCrypto):
		log.DebugContext(ctx, "Unsupported cryptographic object", attrs...)
	case errors.Is(err, errMalformedCrypto):
		log.WarnContext(ctx, "Malformed cryptographic object", attrs...)
	default:
		log.DebugContext(ctx, "No cryptographic object found", attrs...)
	}
}
