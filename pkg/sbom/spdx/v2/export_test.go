package v2

import "github.com/spdx/tools-golang/spdx/v2/v2_3"

// Bridge to expose the SPDX 2.3 marshaler internals to tests in the v2_test package.

// NormalizeLicenses exports normalizeLicenses for testing.
func (m *Marshaler) NormalizeLicenses(licenses []string) (string, []*v2_3.OtherLicense) {
	return m.normalizeLicenses(licenses)
}
