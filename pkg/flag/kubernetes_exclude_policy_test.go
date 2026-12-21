package flag_test

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/flag"
)

func TestK8sFlagGroup_ExcludePolicy(t *testing.T) {
	t.Cleanup(viper.Reset)

	group := flag.NewK8sFlagGroup()
	flags := &flag.Flags{group}

	cmd := &cobra.Command{Use: "k8s"}
	flags.AddFlags(cmd)
	require.NoError(t, cmd.ParseFlags([]string{"--exclude-policy", "testdata/exclude.rego"}))
	require.NoError(t, flags.Bind(cmd))

	opts, err := flags.ToOptions(nil)
	require.NoError(t, err)
	assert.Equal(t, "testdata/exclude.rego", opts.ExcludePolicy)
}
