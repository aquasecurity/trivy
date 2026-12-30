package flag

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLicenseFlagGroup_ToOptions_confidenceLevel(t *testing.T) {
	tests := []struct {
		name    string
		level   float64
		wantErr string
	}{
		{name: "default-like value", level: 0.9},
		{name: "zero", level: 0},
		{name: "one", level: 1},
		{name: "negative", level: -0.1, wantErr: "'--license-confidence-level' must be between 0 and 1"},
		{name: "above one", level: 1.5, wantErr: "'--license-confidence-level' must be between 0 and 1"},
		{name: "NaN", level: math.NaN(), wantErr: "'--license-confidence-level' must be between 0 and 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := NewLicenseFlagGroup()
			f.LicenseConfidenceLevel.value = tt.level

			var opts Options
			err := f.ToOptions(&opts)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.level, opts.LicenseConfidenceLevel)
		})
	}
}
