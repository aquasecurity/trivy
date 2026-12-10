package secret_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/secret"
)

func TestSecretGroupNameOptionalOrAlternation(t *testing.T) {
	tests := []struct {
		name     string
		regex    string
		content  string
		wantText string
	}{
		{
			name:     "alternation with duplicate named capture group",
			regex:    `(?P<secret>foo_[a-zA-Z0-9]+)|bar=(?P<secret>[a-zA-Z0-9]+)`,
			content:  "bar=xK9mP2qR7vL4nW8z\n",
			wantText: "bar=****************\n",
		},
		{
			name:     "optional named capture group unmatched",
			regex:    `prefix=(?:(?P<secret>tok_[a-z0-9]+))?`,
			content:  "prefix=\n",
			wantText: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &secret.Config{
				DisableRuleIDs: []string{"*"},
				CustomRules: []secret.Rule{
					{
						ID:              "custom-group-rule",
						Category:        "general",
						Title:           "Custom Group Rule",
						Severity:        "HIGH",
						Regex:           secret.MustCompile(tt.regex),
						SecretGroupName: "secret",
					},
				},
			}
			scanner := secret.NewScanner(cfg)
			got := scanner.Scan(secret.ScanArgs{
				FilePath: "config.env",
				Content:  strings.NewReader(tt.content),
			})
			if tt.wantText == "" {
				assert.Empty(t, got.Findings)
			} else {
				require.Len(t, got.Findings, 1)
				assert.Equal(t, strings.TrimSuffix(tt.wantText, "\n"), got.Findings[0].Match)
			}
		})
	}
}
