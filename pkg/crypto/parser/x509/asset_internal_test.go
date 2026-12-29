package x509

import (
	stdx509 "crypto/x509"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDescribeCertificateWithoutKey covers an error that parsing never leads to, because it
// rejects a certificate whose key cannot be described.
func TestDescribeCertificateWithoutKey(t *testing.T) {
	cert := certificate{
		Certificate: &stdx509.Certificate{SerialNumber: big.NewInt(1)},
	}
	_, err := cert.describe(derOrigin())
	require.ErrorContains(t, err, "describe certificate key")
}
