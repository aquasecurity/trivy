package crypto

import (
	"crypto/x509/pkix"
	"strconv"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// DescribeAlgorithm describes the algorithm an OID identifies. The size, the subgroup size
// and the curve belong to the key the algorithm is used with and are zero for a signature
// algorithm. Only the ones the catalog names for the OID become part of the identity.
func DescribeAlgorithm(oid string, size, subgroupSize int, curve string) ftypes.CryptoAssetInfo {
	return describeAlgorithm(oid, ftypes.CryptoAlgorithmParameters{
		KeySize:      size,
		SubgroupSize: subgroupSize,
		Curve:        curve,
	})
}

// DescribeSignatureAlgorithm describes the algorithm a signature is made with from its
// AlgorithmIdentifier. The algorithm carries no key parameters, because the key that made the
// signature is not part of it. An RSASSA-PSS signature carries the hashes and the salt length
// from its parameters, which are left out when they are absent or cannot be read.
func DescribeSignatureAlgorithm(identifier pkix.AlgorithmIdentifier) ftypes.CryptoAssetInfo {
	var parameters ftypes.CryptoAlgorithmParameters
	if identifier.Algorithm.Equal(oidRSASSAPSS) {
		if pss, err := parsePSSParameters(identifier.Parameters.FullBytes); err == nil {
			parameters.PSS = pss
		}
	}
	return describeAlgorithm(identifier.Algorithm.String(), parameters)
}

// describeAlgorithm describes the algorithm an OID identifies. Only the parameters the catalog
// names for the OID become part of the identity.
func describeAlgorithm(oid string, stated ftypes.CryptoAlgorithmParameters) ftypes.CryptoAssetInfo {
	found := lookupAlgorithm(oid)

	var parameters ftypes.CryptoAlgorithmParameters
	for _, parameter := range found.parameterNames {
		switch parameter {
		case ftypes.CryptoParameterKeySize:
			parameters.KeySize = stated.KeySize
		case ftypes.CryptoParameterSubgroupSize:
			parameters.SubgroupSize = stated.SubgroupSize
		case ftypes.CryptoParameterCurve:
			parameters.Curve = stated.Curve
		case ftypes.CryptoParameterHash, ftypes.CryptoParameterMGF1Hash, ftypes.CryptoParameterSaltLength:
			// The RSASSA-PSS parameters are stated together.
			parameters.PSS = stated.PSS
		}
	}
	// A subgroup size refines a key size and means nothing without one.
	if parameters.KeySize <= 0 {
		parameters.SubgroupSize = 0
	}

	return ftypes.CryptoAssetInfo{
		Kind: ftypes.CryptoKindAlgorithm,
		Identity: ftypes.CryptoIdentity{
			Method:     ftypes.CryptoMethodOID,
			Value:      oid,
			Parameters: parameters.String(),
		},
		Name: algorithmName(found.name, parameters),

		Algorithm: &ftypes.CryptoAlgorithm{
			Family:    found.family,
			Primitive: found.primitive,
		},
	}
}

// algorithmName names an algorithm by its base name and the values of its parameters. The
// RSASSA-PSS parameters come before the key size, in the order of the vocabulary pattern
// RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]. A subgroup size
// stays out of the name, because the vocabulary pattern DSA[-{length}][-{hashAlgorithm}]
// would read it as a digest.
func algorithmName(base string, parameters ftypes.CryptoAlgorithmParameters) string {
	name := base
	if pss := parameters.PSS; pss != nil {
		// RFC 4055 recommends MGF1 with the hash of the message, so the hash of MGF1 is named
		// only when it differs.
		mask := "MGF1"
		if pss.MGF1Hash != pss.Hash {
			mask += "-" + pss.MGF1Hash
		}
		name += "-" + pss.Hash + "-" + mask + "-" + strconv.Itoa(pss.SaltLength)
	}
	if parameters.KeySize > 0 {
		name += "-" + strconv.Itoa(parameters.KeySize)
	}
	if parameters.Curve != "" {
		name += "-" + parameters.Curve
	}
	return name
}
