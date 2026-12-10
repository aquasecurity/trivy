package artifact_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/commands/artifact"
	"github.com/aquasecurity/trivy/pkg/flag"
)

func TestRunGenerateDefaultConfigIncludesConfigOnlyFlags(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	t.Chdir(t.TempDir())

	// Register a regular key as a bound command flag would.
	viper.Set("scan.scanners", []string{"vuln"})

	opts := flag.Options{
		GlobalOptions: flag.GlobalOptions{
			GenerateDefaultConfig: true,
			Timeout:               time.Minute,
		},
	}
	require.NoError(t, artifact.Run(context.Background(), opts, artifact.TargetFilesystem))

	data, err := os.ReadFile("trivy-default.yaml")
	require.NoError(t, err)

	generated := viper.New()
	generated.SetConfigType("yaml")
	require.NoError(t, generated.ReadConfig(bytes.NewReader(data)))

	for name, want := range flag.ConfigOnlyDefaults() {
		assert.Equal(t, want, generated.GetStringSlice(name), "%s must be written with its default value", name)
	}
	assert.Equal(t, []string{"vuln"}, generated.GetStringSlice("scan.scanners"))
}
