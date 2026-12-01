package spdx

import "github.com/spdx/tools-golang/spdx/v2/v2_3"

// Bridge to expose spdx marshaler internals to tests in the spdx_test package.

// NormalizeLicenses exports normalizeLicenses for testing.
func (m *Marshaler) NormalizeLicenses(licenses []string) (string, []*v2_3.OtherLicense) {
	return m.normalizeLicenses(licenses)
}
