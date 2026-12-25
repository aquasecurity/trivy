package lockfile

import (
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestParser_Parse(t *testing.T) {
	tests := []struct {
		name      string
		inputFile string
		want      []ftypes.Package
	}{
		{
			name:      "happy path",
			inputFile: "testdata/happy.lockfile",
			want: []ftypes.Package{
				{
					ID:      "cglib:cglib-nodep:2.1.2",
					Name:    "cglib:cglib-nodep",
					Version: "2.1.2",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 4,
							EndLine:   4,
						},
					},
				},
				{
					ID:      "junit:junit:4.13.2",
					Name:    "junit:junit",
					Version: "4.13.2",
					Dev:     true,
					Locations: []ftypes.Location{
						{
							StartLine: 5,
							EndLine:   5,
						},
					},
				},
				{
					ID:      "org.springframework:spring-asm:3.1.3.RELEASE",
					Name:    "org.springframework:spring-asm",
					Version: "3.1.3.RELEASE",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 6,
							EndLine:   6,
						},
					},
				},
				{
					ID:      "org.springframework:spring-beans:5.0.5.RELEASE",
					Name:    "org.springframework:spring-beans",
					Version: "5.0.5.RELEASE",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 7,
							EndLine:   7,
						},
					},
				},
			},
		},
		{
			name:      "android test configurations",
			inputFile: "testdata/android.lockfile",
			want: []ftypes.Package{
				{
					ID:      "androidx.core:core:1.13.1",
					Name:    "androidx.core:core",
					Version: "1.13.1",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 4,
							EndLine:   4,
						},
					},
				},
				{
					ID:      "androidx.test.espresso:espresso-core:3.6.1",
					Name:    "androidx.test.espresso:espresso-core",
					Version: "3.6.1",
					Dev:     true,
					Locations: []ftypes.Location{
						{
							StartLine: 6,
							EndLine:   6,
						},
					},
				},
				{
					ID:      "junit:junit:4.13.2",
					Name:    "junit:junit",
					Version: "4.13.2",
					Dev:     true,
					Locations: []ftypes.Location{
						{
							StartLine: 5,
							EndLine:   5,
						},
					},
				},
				{
					// Production dependency of a build type named "qaUnitTest":
					// its configurations look like test configurations, but the
					// tested variant "freeQa" is not in the lockfile.
					ID:      "org.apache.commons:commons-text:1.9",
					Name:    "org.apache.commons:commons-text",
					Version: "1.9",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 7,
							EndLine:   7,
						},
					},
				},
				{
					ID:      "org.mockito:mockito-core:5.11.0",
					Name:    "org.mockito:mockito-core",
					Version: "5.11.0",
					Dev:     false,
					Locations: []ftypes.Location{
						{
							StartLine: 8,
							EndLine:   8,
						},
					},
				},
			},
		},
		{
			name:      "empty",
			inputFile: "testdata/empty.lockfile",
			want:      nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := NewParser()
			f, err := os.Open(tt.inputFile)
			require.NoError(t, err)

			pkgs, _, _ := parser.Parse(t.Context(), f)
			sort.Sort(ftypes.Packages(pkgs))
			assert.Equal(t, tt.want, pkgs)
		})
	}
}

func TestIsTestConfiguration(t *testing.T) {
	// Configurations present in the lockfile the test cases are evaluated
	// against: production configurations of the "debug", "freeDebug" and
	// "freeRelease" variants, plus the production configurations of a build
	// type named "qaUnitTest" (variant "freeQaUnitTest").
	configurations := map[string]bool{
		"debugCompileClasspath":          true,
		"debugRuntimeClasspath":          true,
		"freeDebugCompileClasspath":      true,
		"freeDebugRuntimeClasspath":      true,
		"freeReleaseCompileClasspath":    true,
		"freeReleaseRuntimeClasspath":    true,
		"freeQaUnitTestCompileClasspath": true,
		"freeQaUnitTestRuntimeClasspath": true,
	}

	tests := []struct {
		configuration string
		want          bool
	}{
		// JVM test configurations
		{configuration: "testCompileClasspath", want: true},
		{configuration: "testRuntimeClasspath", want: true},
		// Android test configurations (build variant prefix)
		{configuration: "debugUnitTestCompileClasspath", want: true},
		{configuration: "debugUnitTestRuntimeClasspath", want: true},
		{configuration: "freeReleaseUnitTestRuntimeClasspath", want: true},
		{configuration: "debugAndroidTestCompileClasspath", want: true},
		{configuration: "freeReleaseAndroidTestRuntimeClasspath", want: true},
		{configuration: "debugUnitTestAnnotationProcessorClasspath", want: true},
		// AGP 9 lint classpaths
		{configuration: "debugUnitTestLintChecksClasspath", want: true},
		{configuration: "freeDebugAndroidTestLintChecksClasspath", want: true},
		// Screenshot tests follow the same naming rule
		{configuration: "debugScreenshotTestCompileClasspath", want: true},
		// The unit test configuration of the "qaUnitTest" build type itself is
		// a test configuration: its tested variant is in the lockfile.
		{configuration: "freeQaUnitTestUnitTestCompileClasspath", want: true},
		// Production configurations must never be treated as test configurations
		{configuration: "compileClasspath", want: false},
		{configuration: "runtimeClasspath", want: false},
		{configuration: "releaseRuntimeClasspath", want: false},
		{configuration: "classpath", want: false},
		{configuration: "", want: false},
		// Production configurations of a build type named "qaUnitTest": the
		// tested variant "freeQa" is not in the lockfile, so these stay
		// production even though they match the Android test pattern.
		{configuration: "freeQaUnitTestCompileClasspath", want: false},
		{configuration: "freeQaUnitTestRuntimeClasspath", want: false},
		// Near misses: no variant prefix, or only a partial Android suffix
		{configuration: "UnitTestCompileClasspath", want: false},
		{configuration: "AndroidTestRuntimeClasspath", want: false},
		{configuration: "debugUnitTestClasspath", want: false},
		{configuration: "debugUnitTestRuntimeClasspathExtra", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.configuration, func(t *testing.T) {
			assert.Equal(t, tt.want, isTestConfiguration(tt.configuration, configurations))
		})
	}

	// Without the tested variant in the lockfile (e.g. a lockfile written for a
	// single configuration), an Android test configuration stays production.
	t.Run("tested variant not in lockfile", func(t *testing.T) {
		assert.False(t, isTestConfiguration("debugUnitTestCompileClasspath", map[string]bool{}))
	})
}
