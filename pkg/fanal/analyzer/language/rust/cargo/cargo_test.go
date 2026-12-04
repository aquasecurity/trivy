package cargo

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func Test_cargoAnalyzer_Analyze(t *testing.T) {
	tests := []struct {
		name string
		file string
		want *analyzer.AnalysisResult
	}{
		{
			name: "happy path",
			file: "testdata/happy.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 13,
										EndLine:   20,
									},
								},
								DependsOn: []string{
									"memchr@1.0.2",
									"regex-syntax@0.5.6",
									"regex@1.7.3",
								},
							},
							{
								ID:           "memchr@1.0.2",
								Name:         "memchr",
								Version:      "1.0.2",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 28,
										EndLine:   35,
									},
								},
								DependsOn: []string{"libc@0.2.140"},
							},
							{
								ID:           "regex@1.7.3",
								Name:         "regex",
								Version:      "1.7.3",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 43,
										EndLine:   52,
									},
								},
								DependsOn: []string{
									"aho-corasick@0.7.20",
									"memchr@2.5.0",
									"regex-syntax@0.6.29",
								},
							},
							{
								ID:           "regex-syntax@0.5.6",
								Name:         "regex-syntax",
								Version:      "0.5.6",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 54,
										EndLine:   61,
									},
								},
								DependsOn: []string{"ucd-util@0.1.10"},
							},
							{
								ID:           "aho-corasick@0.7.20",
								Name:         "aho-corasick",
								Version:      "0.7.20",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 4,
										EndLine:   11,
									},
								},
								DependsOn: []string{"memchr@2.5.0"},
							},
							{
								ID:           "libc@0.2.140",
								Name:         "libc",
								Version:      "0.2.140",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 22,
										EndLine:   26,
									},
								},
							},
							{
								ID:           "memchr@2.5.0",
								Name:         "memchr",
								Version:      "2.5.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 37,
										EndLine:   41,
									},
								},
							},
							{
								ID:           "regex-syntax@0.6.29",
								Name:         "regex-syntax",
								Version:      "0.6.29",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 63,
										EndLine:   67,
									},
								},
							},
							{
								ID:           "ucd-util@0.1.10",
								Name:         "ucd-util",
								Version:      "0.1.10",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 69,
										EndLine:   73,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "Cargo.toml doesn't include `Dependencies` field",
			file: "testdata/toml-only-workspace-deps.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 4,
										EndLine:   9,
									},
								},
								DependsOn: []string{
									"memchr@2.5.0",
								},
							},
							{
								ID:           "memchr@2.5.0",
								Name:         "memchr",
								Version:      "2.5.0",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 11,
										EndLine:   15,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "no Cargo.toml",
			file: "testdata/no-cargo-toml.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "aho-corasick@0.7.20",
								Name:         "aho-corasick",
								Version:      "0.7.20",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 4,
										EndLine:   11,
									},
								},
								DependsOn: []string{"memchr@2.5.0"},
							},
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 13,
										EndLine:   20,
									},
								},
								DependsOn: []string{
									"memchr@1.0.2",
									"regex-syntax@0.5.6",
									"regex@1.7.3",
								},
							},
							{
								ID:           "libc@0.2.140",
								Name:         "libc",
								Version:      "0.2.140",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 22,
										EndLine:   26,
									},
								},
							},
							{
								ID:           "memchr@1.0.2",
								Name:         "memchr",
								Version:      "1.0.2",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 28,
										EndLine:   35,
									},
								},
								DependsOn: []string{"libc@0.2.140"},
							},
							{
								ID:           "memchr@2.5.0",
								Name:         "memchr",
								Version:      "2.5.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 37,
										EndLine:   41,
									},
								},
							},
							{
								ID:           "regex@1.7.3",
								Name:         "regex",
								Version:      "1.7.3",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 43,
										EndLine:   52,
									},
								},
								DependsOn: []string{
									"aho-corasick@0.7.20",
									"memchr@2.5.0",
									"regex-syntax@0.6.29",
								},
							},
							{
								ID:           "regex-syntax@0.5.6",
								Name:         "regex-syntax",
								Version:      "0.5.6",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 54,
										EndLine:   61,
									},
								},
								DependsOn: []string{"ucd-util@0.1.10"},
							},
							{
								ID:           "regex-syntax@0.6.29",
								Name:         "regex-syntax",
								Version:      "0.6.29",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 63,
										EndLine:   67,
									},
								},
							},
							{
								ID:           "ucd-util@0.1.10",
								Name:         "ucd-util",
								Version:      "0.1.10",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 69,
										EndLine:   73,
									},
								},
							},
							{
								ID:           "winapi@0.3.9",
								Name:         "winapi",
								Version:      "0.3.9",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 75,
										EndLine:   83,
									},
								},
								DependsOn: []string{
									"winapi-i686-pc-windows-gnu@0.4.0",
									"winapi-x86_64-pc-windows-gnu@0.4.0",
								},
							},
							{
								ID:           "winapi-i686-pc-windows-gnu@0.4.0",
								Name:         "winapi-i686-pc-windows-gnu",
								Version:      "0.4.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 85,
										EndLine:   89,
									},
								},
							},
							{
								ID:           "winapi-x86_64-pc-windows-gnu@0.4.0",
								Name:         "winapi-x86_64-pc-windows-gnu",
								Version:      "0.4.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 91,
										EndLine:   95,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "wrong Cargo.toml",
			file: "testdata/wrong-cargo-toml.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{"memchr@2.5.0"},
							},
							{
								ID:           "memchr@2.5.0",
								Name:         "memchr",
								Version:      "2.5.0",
								Indirect:     false,
								Relationship: types.RelationshipUnknown,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   16,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "broken Cargo.lock",
			file: "testdata/sad.txtar",
			want: &analyzer.AnalysisResult{},
		},
		{
			name: "version.workspace = true inherits from workspace.package.version",
			file: "testdata/version-workspace-inherit.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "afc012b7e68b6638",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"myapp@2.0.0",
								},
							},
							{
								ID:           "myapp@2.0.0",
								Name:         "myapp",
								Version:      "2.0.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"serde@1.0.195",
								},
							},
							{
								ID:           "serde@1.0.195",
								Name:         "serde",
								Version:      "1.0.195",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   16,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "workspace members",
			file: "testdata/toml-workspace-members.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "35c3ea1485ef5aae",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"member@0.1.0",
									"member2@0.1.0",
								},
							},
							{
								ID:           "member@0.1.0",
								Name:         "member",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 30,
										EndLine:   37,
									},
								},
								DependsOn: []string{
									"gdb-command@0.7.6",
									"member2@0.1.0",
									"rand_core@0.5.1",
								},
							},
							{
								ID:           "member2@0.1.0",
								Name:         "member2",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 39,
										EndLine:   48,
									},
								},
								DependsOn: []string{
									"rand_core@0.4.3",
									"rand_core@0.6.4",
									"regex@1.10.2",
									"tantivy-fst@0.5.0",
								},
							},
							{
								ID:           "gdb-command@0.7.6",
								Name:         "gdb-command",
								Version:      "0.7.6",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 14,
										EndLine:   22,
									},
								},
								DependsOn: []string{
									"regex@1.10.2",
									"wait-timeout@0.2.0",
								},
							},
							{
								ID:           "rand_core@0.4.3",
								Name:         "rand_core",
								Version:      "0.4.3",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 56,
										EndLine:   60,
									},
								},
							},
							{
								ID:           "rand_core@0.5.1",
								Name:         "rand_core",
								Version:      "0.5.1",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 62,
										EndLine:   66,
									},
								},
							},
							{
								ID:           "rand_core@0.6.4",
								Name:         "rand_core",
								Version:      "0.6.4",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 68,
										EndLine:   72,
									},
								},
							},
							{
								ID:           "regex@1.10.2",
								Name:         "regex",
								Version:      "1.10.2",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 74,
										EndLine:   84,
									},
								},
								DependsOn: []string{
									"aho-corasick@1.1.2",
									"memchr@2.6.4",
									"regex-automata@0.4.3",
									"regex-syntax@0.8.2",
								},
							},
							{
								ID:           "tantivy-fst@0.5.0",
								Name:         "tantivy-fst",
								Version:      "0.5.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 103,
										EndLine:   106,
									},
								},
							},
							{
								ID:           "aho-corasick@1.1.2",
								Name:         "aho-corasick",
								Version:      "1.1.2",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   12,
									},
								},
								DependsOn: []string{"memchr@2.6.4"},
							},
							{
								ID:           "libc@0.2.150",
								Name:         "libc",
								Version:      "0.2.150",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 24,
										EndLine:   28,
									},
								},
							},
							{
								ID:           "memchr@2.6.4",
								Name:         "memchr",
								Version:      "2.6.4",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 50,
										EndLine:   54,
									},
								},
							},
							{
								ID:           "regex-automata@0.4.3",
								Name:         "regex-automata",
								Version:      "0.4.3",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 86,
										EndLine:   95,
									},
								},
								DependsOn: []string{
									"aho-corasick@1.1.2",
									"memchr@2.6.4",
									"regex-syntax@0.8.2",
								},
							},
							{
								ID:           "regex-syntax@0.8.2",
								Name:         "regex-syntax",
								Version:      "0.8.2",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 97,
										EndLine:   101,
									},
								},
							},
							{
								ID:           "wait-timeout@0.2.0",
								Name:         "wait-timeout",
								Version:      "0.2.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 114,
										EndLine:   121,
									},
								},
								DependsOn: []string{"libc@0.2.150"},
							},
						},
					},
				},
			},
		},
		{
			name: "workspace members",
			file: "testdata/toml-workspace-glob.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "fbcbfc8e1114c435",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"member1@0.1.0",
									"member2@0.1.0",
								},
							},
							{
								ID:           "member1@0.1.0",
								Name:         "member1",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 30,
										EndLine:   35,
									},
								},
								DependsOn: []string{
									"gdb-command@0.7.6",
								},
							},
							{
								ID:           "member2@0.1.0",
								Name:         "member2",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 37,
										EndLine:   42,
									},
								},
								DependsOn: []string{
									"regex@1.10.2",
								},
							},
							{
								ID:           "gdb-command@0.7.6",
								Name:         "gdb-command",
								Version:      "0.7.6",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 14,
										EndLine:   22,
									},
								},
								DependsOn: []string{
									"regex@1.10.2",
									"wait-timeout@0.2.0",
								},
							},
							{
								ID:           "regex@1.10.2",
								Name:         "regex",
								Version:      "1.10.2",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 50,
										EndLine:   60,
									},
								},
								DependsOn: []string{
									"aho-corasick@1.1.2",
									"memchr@2.6.4",
									"regex-automata@0.4.3",
									"regex-syntax@0.8.2",
								},
							},
							{
								ID:           "aho-corasick@1.1.2",
								Name:         "aho-corasick",
								Version:      "1.1.2",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   12,
									},
								},
								DependsOn: []string{"memchr@2.6.4"},
							},
							{
								ID:           "libc@0.2.150",
								Name:         "libc",
								Version:      "0.2.150",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 24,
										EndLine:   28,
									},
								},
							},
							{
								ID:           "memchr@2.6.4",
								Name:         "memchr",
								Version:      "2.6.4",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 44,
										EndLine:   48,
									},
								},
							},
							{
								ID:           "regex-automata@0.4.3",
								Name:         "regex-automata",
								Version:      "0.4.3",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 62,
										EndLine:   71,
									},
								},
								DependsOn: []string{
									"aho-corasick@1.1.2",
									"memchr@2.6.4",
									"regex-syntax@0.8.2",
								},
							},
							{
								ID:           "regex-syntax@0.8.2",
								Name:         "regex-syntax",
								Version:      "0.8.2",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 73,
										EndLine:   77,
									},
								},
							},
							{
								ID:           "wait-timeout@0.2.0",
								Name:         "wait-timeout",
								Version:      "0.2.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 79,
										EndLine:   86,
									},
								},
								DependsOn: []string{"libc@0.2.150"},
							},
						},
					},
				},
			},
		},
		{
			name: "dependencies declared without version (git and path)",
			file: "testdata/deps-without-version.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   14,
									},
								},
								DependsOn: []string{
									"fst-consumer@1.0.0",
									"local@0.1.0",
									"log@0.4.34",
									"tantivy-fst@0.5.0",
								},
							},
							{
								ID:           "fst-consumer@1.0.0",
								Name:         "fst-consumer",
								Version:      "1.0.0",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 28,
										EndLine:   35,
									},
								},
								DependsOn: []string{
									"tantivy-fst@0.3.0",
								},
							},
							{
								ID:           "local@0.1.0",
								Name:         "local",
								Version:      "0.1.0",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 43,
										EndLine:   48,
									},
								},
								DependsOn: []string{
									"itoa@1.0.18",
								},
							},
							{
								ID:           "log@0.4.34",
								Name:         "log",
								Version:      "0.4.34",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 50,
										EndLine:   54,
									},
								},
							},
							{
								ID:           "tantivy-fst@0.5.0",
								Name:         "tantivy-fst",
								Version:      "0.5.0",
								Indirect:     false,
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 85,
										EndLine:   93,
									},
								},
								DependsOn: []string{
									"byteorder@1.5.0",
									"regex-syntax@0.8.11",
									"utf8-ranges@1.0.5",
								},
							},
							{
								ID:           "byteorder@1.5.0",
								Name:         "byteorder",
								Version:      "1.5.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 16,
										EndLine:   20,
									},
								},
							},
							{
								ID:           "itoa@1.0.18",
								Name:         "itoa",
								Version:      "1.0.18",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 37,
										EndLine:   41,
									},
								},
							},
							{
								ID:           "regex-syntax@0.8.11",
								Name:         "regex-syntax",
								Version:      "0.8.11",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 67,
										EndLine:   71,
									},
								},
							},
							{
								ID:           "tantivy-fst@0.3.0",
								Name:         "tantivy-fst",
								Version:      "0.3.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 73,
										EndLine:   77,
									},
								},
							},
							{
								ID:           "utf8-ranges@1.0.5",
								Name:         "utf8-ranges",
								Version:      "1.0.5",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 95,
										EndLine:   99,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "workspace members depend on different versions of one crate",
			file: "testdata/workspace-different-versions.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "c0568ce3b6f8ab1d",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"a@0.1.0",
									"b@0.1.0",
								},
							},
							{
								ID:           "a@0.1.0",
								Name:         "a",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
								},
							},
							{
								ID:           "b@0.1.0",
								Name:         "b",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   18,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 32,
										EndLine:   39,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 41,
										EndLine:   45,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 26,
										EndLine:   30,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "versionless git dependency is not matched to another member",
			file: "testdata/workspace-git-and-version.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "c0568ce3b6f8ab1d",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"a@0.1.0",
									"b@0.1.0",
								},
							},
							{
								ID:           "a@0.1.0",
								Name:         "a",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "b@0.1.0",
								Name:         "b",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   17,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 25,
										EndLine:   32,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 34,
										EndLine:   37,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 19,
										EndLine:   23,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "inherited dependency keeps its version beside another dev version",
			file: "testdata/workspace-inherit-dev-version.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "5229efa78c3c4901",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"member@0.1.0",
								},
							},
							{
								ID:           "member@0.1.0",
								Name:         "member",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 11,
										EndLine:   17,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 28,
										EndLine:   32,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "target-specific table keeps a different version",
			file: "testdata/target-specific-versions.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   11,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 19,
										EndLine:   26,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 28,
										EndLine:   32,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 13,
										EndLine:   17,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "root package and workspace dependencies keep different versions",
			file: "testdata/root-and-workspace-deps.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
								},
							},
							{
								ID:           "member@0.1.0",
								Name:         "member",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 18,
										EndLine:   23,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 25,
										EndLine:   32,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 34,
										EndLine:   38,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   16,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "inherited git dependency is matched to the inheriting member",
			file: "testdata/workspace-inherited-git.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "425d209edd3f083a",
								Relationship: types.RelationshipRoot,
								DependsOn: []string{
									"a@0.1.0",
									"b@0.1.0",
								},
							},
							{
								ID:           "a@0.1.0",
								Name:         "a",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "b@0.1.0",
								Name:         "b",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   17,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 25,
										EndLine:   32,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 34,
										EndLine:   37,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 19,
										EndLine:   23,
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "root git dependency is not matched to a member version",
			file: "testdata/root-git-and-member-version.txtar",
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.Cargo,
						FilePath: "Cargo.lock",
						Packages: types.Packages{
							{
								ID:           "app@0.1.0",
								Name:         "app",
								Version:      "0.1.0",
								Relationship: types.RelationshipRoot,
								Locations: []types.Location{
									{
										StartLine: 5,
										EndLine:   10,
									},
								},
								DependsOn: []string{
									"smallvec@1.6.0",
								},
							},
							{
								ID:           "b@0.1.0",
								Name:         "b",
								Version:      "0.1.0",
								Relationship: types.RelationshipWorkspace,
								Locations: []types.Location{
									{
										StartLine: 12,
										EndLine:   17,
									},
								},
								DependsOn: []string{
									"smallvec@0.6.14",
								},
							},
							{
								ID:           "smallvec@0.6.14",
								Name:         "smallvec",
								Version:      "0.6.14",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 25,
										EndLine:   32,
									},
								},
								DependsOn: []string{
									"maybe-uninit@2.0.0",
								},
							},
							{
								ID:           "smallvec@1.6.0",
								Name:         "smallvec",
								Version:      "1.6.0",
								Relationship: types.RelationshipDirect,
								Locations: []types.Location{
									{
										StartLine: 34,
										EndLine:   37,
									},
								},
							},
							{
								ID:           "maybe-uninit@2.0.0",
								Name:         "maybe-uninit",
								Version:      "2.0.0",
								Indirect:     true,
								Relationship: types.RelationshipIndirect,
								Locations: []types.Location{
									{
										StartLine: 19,
										EndLine:   23,
									},
								},
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := newCargoAnalyzer(analyzer.AnalyzerOptions{})
			require.NoError(t, err)

			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{
				FS: testutil.TxtarToFS(t, tt.file),
			})

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMatchVersion(t *testing.T) {
	tests := []struct {
		name       string
		version    string // version from Cargo.lock
		constraint string // version from Cargo.toml
		want       bool
	}{
		{
			name:       "major version == 0.",
			version:    "0.0.4",
			constraint: "0.0.3",
			want:       false,
		},
		{
			name:       "major version > 0.",
			version:    "1.2.4",
			constraint: "1.2.3",
			want:       true,
		},
		{
			name:       "Caret prefix",
			version:    "1.5.0",
			constraint: "^1.2",
			want:       true,
		},
		{
			name:       "Tilde prefix. Minor version",
			version:    "1.3.4",
			constraint: "~ 1.2",
			want:       false,
		},
		{
			name:       "Tilde prefix. Patch version",
			version:    "1.2.4",
			constraint: "~ 1.2.3",
			want:       true,
		},
		{
			name:       "Comparison prefix",
			version:    "2.5.0",
			constraint: "< 2.5.0",
			want:       false,
		},
		{
			name:       "Multiple prefixes",
			version:    "2.5.0",
			constraint: ">= 2.5, < 2.5.1",
			want:       true,
		},
		{
			name:       "= prefix",
			version:    "2.5.0",
			constraint: "= 2.5",
			want:       true,
		},
		{
			name:       "`*` constraint",
			version:    "2.5.0",
			constraint: "*",
			want:       true,
		},
		{
			name:       "constraint with `.*`",
			version:    "2.5.0",
			constraint: "2.5.*",
			want:       true,
		},
		{
			name:       "empty constraint",
			version:    "2.5.0",
			constraint: "",
			want:       true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := cargoAnalyzer{
				comparer: compare.GenericComparer{},
			}
			match, _ := a.matchVersion(tt.version, tt.constraint)
			assert.Equal(t, tt.want, match)
		})
	}
}
