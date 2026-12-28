package result_test

import (
	"testing"
	"time"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/clock"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/result"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vex"
)

func TestFilter(t *testing.T) {
	var (
		pkg1 = ftypes.Package{
			ID:      "foo@v1.2.3",
			Name:    "foo",
			Version: "v1.2.3",
			Identifier: ftypes.PkgIdentifier{
				UID: "01",
				PURL: &packageurl.PackageURL{
					Type:      packageurl.TypeGolang,
					Namespace: "github.com/aquasecurity",
					Name:      "foo",
					Version:   "v1.2.3",
				},
			},
		}
		vuln1 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0001",
			PkgName:          pkg1.Name,
			InstalledVersion: pkg1.Version,
			FixedVersion:     "1.2.4",
			PkgIdentifier: ftypes.PkgIdentifier{
				UID:  pkg1.Identifier.UID,
				PURL: pkg1.Identifier.PURL,
			},
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		vuln2 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0002",
			PkgName:          pkg1.Name,
			InstalledVersion: pkg1.Version,
			FixedVersion:     "1.2.4",
			PkgIdentifier: ftypes.PkgIdentifier{
				UID:  pkg1.Identifier.UID,
				PURL: pkg1.Identifier.PURL,
			},
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityCritical.String(),
			},
		}
		vuln3 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0003",
			PkgName:          "foo",
			InstalledVersion: "1.2.3",
			FixedVersion:     "1.2.4",
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		vuln4 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0004",
			PkgName:          "foo",
			InstalledVersion: "1.2.3",
			FixedVersion:     "1.2.4",
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		vuln5 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0005",
			PkgName:          "foo",
			InstalledVersion: "1.2.3",
			FixedVersion:     "1.2.4",
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		vuln6 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0006",
			PkgName:          "foo",
			InstalledVersion: "v1.2.3",
			FixedVersion:     "1.2.4",
			PkgIdentifier: ftypes.PkgIdentifier{
				PURL: &packageurl.PackageURL{
					Type:      packageurl.TypeGolang,
					Namespace: "github.com/aquasecurity",
					Name:      "foo",
					Version:   "v1.2.3",
				},
			},
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		vuln7 = types.DetectedVulnerability{
			VulnerabilityID:  "CVE-2019-0007",
			PkgName:          "bar",
			InstalledVersion: "v2.3.4",
			FixedVersion:     "2.3.5",
			PkgIdentifier: ftypes.PkgIdentifier{
				PURL: &packageurl.PackageURL{
					Type:      packageurl.TypeGolang,
					Namespace: "github.com/aquasecurity",
					Name:      "bar",
					Version:   "v2.3.4",
				},
			},
			Vulnerability: dbTypes.Vulnerability{
				Severity: dbTypes.SeverityLow.String(),
			},
		}
		misconf1 = types.DetectedMisconfiguration{
			Type:     "Kubernetes Security Check",
			ID:       "ID100",
			AVDID:    "AVD-ID100",
			Title:    "Bad Deployment",
			Message:  "something bad",
			Severity: dbTypes.SeverityHigh.String(),
			Status:   types.MisconfStatusFailure,
		}
		misconf2 = types.DetectedMisconfiguration{
			Type:     "Kubernetes Security Check",
			ID:       "ID200",
			AVDID:    "AVD-ID200",
			Title:    "Bad Pod",
			Message:  "something bad",
			Severity: dbTypes.SeverityLow.String(),
			Status:   types.MisconfStatusPassed,
		}
		misconf3 = types.DetectedMisconfiguration{
			Type:     "Kubernetes Security Check",
			ID:       "ID300",
			AVDID:    "AVD-ID300",
			Title:    "Bad Job",
			Message:  "something bad",
			Severity: dbTypes.SeverityLow.String(),
			Status:   types.MisconfStatusFailure,
		}
		misconf4 = types.DetectedMisconfiguration{
			Type:     "Kubernetes Security Check",
			ID:       "ID400",
			Aliases:  []string{"AVD-ID400"},
			Title:    "Bad Job",
			Message:  "something bad",
			Severity: dbTypes.SeverityLow.String(),
			Status:   types.MisconfStatusFailure,
		}
		secret1 = types.DetectedSecret{
			RuleID:    "generic-wanted-rule",
			Severity:  dbTypes.SeverityHigh.String(),
			Title:     "Secret that should pass filter on rule id",
			StartLine: 1,
			EndLine:   2,
			Match:     "*****",
		}
		cryptoKey = ftypes.CryptoAsset{
			AssetID: "8c2f0e5a91d34b76",
			CryptoAssetInfo: ftypes.CryptoAssetInfo{
				Kind:    ftypes.CryptoKindKey,
				KeyType: ftypes.CryptoKeyTypePublic,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodSPKISHA256,
					Value:  "4f1c",
				},
				Name: "RSA-1024 public key",
				Key:  &ftypes.CryptoKey{Size: 1024},
			},
			FilePath: "app/legacy.pem",
		}
		cryptoCertificate = ftypes.CryptoAsset{
			AssetID: "1e7b3d9c04a65f28",
			CryptoAssetInfo: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindCertificate,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodSHA256,
					Value:  "5e0b",
				},
				Name:        "CN=legacy.example.com",
				Certificate: &ftypes.CryptoCertificate{Subject: "CN=legacy.example.com"},
			},
			FilePath: "app/legacy.pem",
		}
		smallRSAKey = types.CryptoFinding{
			RuleID:   "CRYPTO-0002",
			Title:    "Small RSA key",
			Severity: dbTypes.SeverityHigh.String(),
			AssetID:  cryptoKey.AssetID,
			Evidence: types.CryptoEvidence{KeySize: 1024},
		}
		expiredCertificate = types.CryptoFinding{
			RuleID:   "CRYPTO-0004",
			Title:    "Expired certificate",
			Severity: dbTypes.SeverityMedium.String(),
			AssetID:  cryptoCertificate.AssetID,
		}
		cryptoRootCertificate = ftypes.CryptoAsset{
			AssetID: "7a3d51c8e02b94f6",
			CryptoAssetInfo: ftypes.CryptoAssetInfo{
				Kind: ftypes.CryptoKindCertificate,
				Identity: ftypes.CryptoIdentity{
					Method: ftypes.CryptoMethodSHA256,
					Value:  "7a3d",
				},
				Name:        "CN=Old Root CA",
				Certificate: &ftypes.CryptoCertificate{Subject: "CN=Old Root CA"},
			},
			FilePath: "etc/ssl/certs/old-root.pem",
		}
		unknownAssetFinding = types.CryptoFinding{
			RuleID:   "CRYPTO-0002",
			Title:    "Small RSA key",
			Severity: dbTypes.SeverityHigh.String(),
			AssetID:  "deadbeef",
		}
		expiredRootCertificate = types.CryptoFinding{
			RuleID:   "CRYPTO-0004",
			Title:    "Expired certificate",
			Severity: dbTypes.SeverityMedium.String(),
			AssetID:  cryptoRootCertificate.AssetID,
		}
		secret2 = types.DetectedSecret{
			RuleID:    "generic-unwanted-rule",
			Severity:  dbTypes.SeverityLow.String(),
			Title:     "Secret that should not pass filter on rule id",
			StartLine: 3,
			EndLine:   4,
			Match:     "*****",
		}
		secret3 = types.DetectedSecret{
			RuleID:    "generic-unwanted-rule2",
			Severity:  dbTypes.SeverityLow.String(),
			Title:     "Secret that should not pass filter on rule id",
			StartLine: 5,
			EndLine:   6,
			Match:     "*****",
		}
		license1 = types.DetectedLicense{
			Name:       "GPL-3.0",
			Severity:   dbTypes.SeverityLow.String(),
			PkgName:    "foo",
			FilePath:   "usr/share/gcc/python/libstdcxx/v6/__init__.py",
			Category:   "restricted",
			Confidence: 1,
		}
		license2 = types.DetectedLicense{
			Name:       "GPL-3.0",
			PkgName:    "bar",
			Severity:   dbTypes.SeverityLow.String(),
			FilePath:   "usr/share/gcc/python/libstdcxx/v6/printers.py",
			Category:   "restricted",
			Confidence: 1,
		}
		license3 = types.DetectedLicense{
			Name:       "mit AND GPL-2.0-or-later",
			Severity:   dbTypes.SeverityLow.String(),
			FilePath:   "usr/share/gcc/python/libstdcxx/v6/__init__.py",
			Category:   "restricted",
			Confidence: 1,
		}
		license4 = types.DetectedLicense{
			Name:       "Apache-2.0 WITH LLVM-exception",
			Severity:   dbTypes.SeverityLow.String(),
			FilePath:   "usr/share/llvm/LICENSE.txt",
			Category:   "restricted",
			Confidence: 1,
		}
		license5 = types.DetectedLicense{
			Name:       "GPL-3.0 WITH GCC-exception-3.1",
			Severity:   dbTypes.SeverityLow.String(),
			FilePath:   "usr/share/gcc/LICENSE.txt",
			Category:   "restricted",
			Confidence: 1,
		}
	)
	type args struct {
		report         types.Report
		severities     []dbTypes.Severity
		ignoreStatuses []dbTypes.Status
		ignoreFile     string
		policyFile     string
		vexPath        string
	}
	tests := []struct {
		name string
		args args
		want types.Report
	}{
		{
			name: "severities",
			args: args{
				report: types.Report{
					Results: []types.Result{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1, // filtered
								vuln2,
							},
							Misconfigurations: []types.DetectedMisconfiguration{
								misconf1,
								misconf2, // filtered
							},
							Secrets: []types.DetectedSecret{
								secret1,
								secret2, // filtered
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
					dbTypes.SeverityHigh,
				},
			},
			want: types.Report{
				Results: []types.Result{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							vuln2,
						},
						MisconfSummary: &types.MisconfSummary{
							Successes: 0,
							Failures:  1,
						},
						Misconfigurations: []types.DetectedMisconfiguration{
							misconf1,
						},
						Secrets: []types.DetectedSecret{
							secret1,
						},
					},
				},
			},
		},
		{
			name: "crypto findings by severity",
			args: args{
				report: types.Report{
					Results: []types.Result{
						{
							Class:        types.ClassCrypto,
							CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate},
							CryptoFindings: []types.CryptoFinding{
								smallRSAKey,
								expiredCertificate, // filtered
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityHigh,
				},
			},
			want: types.Report{
				Results: []types.Result{
					{
						Class:        types.ClassCrypto,
						CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate},
						CryptoFindings: []types.CryptoFinding{
							smallRSAKey,
						},
					},
				},
			},
		},
		{
			name: "crypto findings all filtered",
			args: args{
				report: types.Report{
					Results: []types.Result{
						{
							Class:        types.ClassCrypto,
							CryptoAssets: []ftypes.CryptoAsset{cryptoCertificate},
							CryptoFindings: []types.CryptoFinding{
								expiredCertificate, // filtered
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
				},
			},
			want: types.Report{
				Results: []types.Result{
					{
						Class:        types.ClassCrypto,
						CryptoAssets: []ftypes.CryptoAsset{cryptoCertificate},
					},
				},
			},
		},
		{
			name: "crypto findings by ignore file",
			args: args{
				report: types.Report{
					Results: []types.Result{
						{
							Class:        types.ClassCrypto,
							CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate},
							CryptoFindings: []types.CryptoFinding{
								smallRSAKey,
								expiredCertificate, // ignored
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityMedium,
					dbTypes.SeverityHigh,
				},
				ignoreFile: "testdata/.trivyignore",
			},
			want: types.Report{
				Results: []types.Result{
					{
						Class:        types.ClassCrypto,
						CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate},
						CryptoFindings: []types.CryptoFinding{
							smallRSAKey,
						},
					},
				},
			},
		},
		{
			name: "crypto findings by ignore yaml",
			args: args{
				report: types.Report{
					Results: []types.Result{
						{
							Class:        types.ClassCrypto,
							CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate, cryptoRootCertificate},
							CryptoFindings: []types.CryptoFinding{
								smallRSAKey,            // ignored
								expiredCertificate,     // path does not match
								expiredRootCertificate, // ignored
								unknownAssetFinding,    // no asset, so no path to match
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityMedium,
					dbTypes.SeverityHigh,
				},
				ignoreFile: "testdata/.trivyignore.yaml",
			},
			want: types.Report{
				Results: []types.Result{
					{
						Class:        types.ClassCrypto,
						CryptoAssets: []ftypes.CryptoAsset{cryptoKey, cryptoCertificate, cryptoRootCertificate},
						CryptoFindings: []types.CryptoFinding{
							expiredCertificate,
							unknownAssetFinding,
						},
					},
				},
			},
		},
		{
			name: "filter by VEX",
			args: args{
				report: types.Report{
					ArtifactName: ".",
					ArtifactType: ftypes.TypeFilesystem,
					Results: types.Results{
						types.Result{
							Target:   "gobinary",
							Class:    types.ClassLangPkg,
							Type:     ftypes.GoBinary,
							Packages: []ftypes.Package{pkg1},
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1,
								vuln2,
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
					dbTypes.SeverityHigh,
					dbTypes.SeverityMedium,
					dbTypes.SeverityLow,
					dbTypes.SeverityUnknown,
				},
				vexPath: "testdata/openvex.json",
			},
			want: types.Report{
				ArtifactName: ".",
				ArtifactType: ftypes.TypeFilesystem,
				Results: types.Results{
					types.Result{
						Target:   "gobinary",
						Class:    types.ClassLangPkg,
						Type:     ftypes.GoBinary,
						Packages: []ftypes.Package{pkg1},
						Vulnerabilities: []types.DetectedVulnerability{
							vuln2,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeVulnerability,
								Status:    types.FindingStatusNotAffected,
								Statement: "vulnerable_code_not_in_execute_path",
								Source:    "testdata/openvex.json",
								Finding:   vuln1,
							},
						},
					},
				},
			},
		},
		{
			name: "ignore unfixed",
			args: args{
				report: types.Report{
					Results: types.Results{
						types.Result{
							Target: "debian:11 (debian 11)",
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1,
								vuln2,
							},
						},
					},
				},
				severities: []dbTypes.Severity{dbTypes.SeverityHigh},
				ignoreStatuses: []dbTypes.Status{
					dbTypes.StatusWillNotFix,
					dbTypes.StatusEndOfLife,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Target: "debian:11 (debian 11)",
					},
				},
			},
		},
		{
			name: "ignore file",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Target: "package-lock.json",
							Class:  types.ClassLangPkg,
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1, // ignored
								vuln2, // filtered by severity
								vuln3,
								vuln4,
								vuln5, // ignored
								vuln6, // ignored
							},
						},
						{
							Target: "deployment.yaml",
							Class:  types.ClassConfig,
							Misconfigurations: []types.DetectedMisconfiguration{
								misconf1,
								misconf2,
								misconf3, // ignored
								misconf4, // ignored
							},
						},
						{
							Target: "config.yaml",
							Secrets: []types.DetectedSecret{
								secret1,
								secret2,
							},
						},
						{
							Target: "LICENSE.txt",
							Licenses: []types.DetectedLicense{
								license1, // ignored
								license3,
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityLow,
					dbTypes.SeverityHigh,
				},
				ignoreFile: "testdata/.trivyignore",
			},
			want: types.Report{
				Results: types.Results{
					{
						Target: "package-lock.json",
						Class:  types.ClassLangPkg,
						Vulnerabilities: []types.DetectedVulnerability{
							vuln3,
							vuln4,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: vuln1,
							},
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: vuln5,
							},
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: vuln6,
							},
						},
					},
					{
						Target: "deployment.yaml",
						Class:  types.ClassConfig,
						MisconfSummary: &types.MisconfSummary{
							Successes: 1,
							Failures:  1,
						},
						Misconfigurations: []types.DetectedMisconfiguration{
							misconf1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeMisconfiguration,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: misconf3,
							},
							{
								Type:    types.FindingTypeMisconfiguration,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: misconf4,
							},
						},
					},
					{
						Target: "config.yaml",
						Secrets: []types.DetectedSecret{
							secret1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeSecret,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: secret2,
							},
						},
					},
					{
						Target: "LICENSE.txt",
						Licenses: []types.DetectedLicense{
							license3,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeLicense,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore",
								Finding: license1,
							},
						},
					},
				},
			},
		},
		{
			name: "ignore yaml",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Target: "foo/package-lock.json",
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1, // ignored
								vuln2, // filtered by severity
								vuln3, // ignored
								vuln4,
								vuln5, // ignored
								vuln6,
								vuln7, // filtered by PURL
							},
						},
						{
							Target: "app/Dockerfile",
							Misconfigurations: []types.DetectedMisconfiguration{
								misconf1, // ignored
								misconf2, // ignored
								misconf3,
								misconf4, // ignored
							},
						},
						{
							Target: "config.yaml",
							Secrets: []types.DetectedSecret{
								secret1,
								secret2, // ignored
								secret3, // ignored
							},
						},
						{
							Target: "LICENSE.txt",
							Licenses: []types.DetectedLicense{
								license1, // ignored
								license2,
								license3, // ignored by combination for 2 licenses
								license4, // ignored by WITH operator
								license5, // not ignored (different exception)
							},
						},
					},
				},
				ignoreFile: "testdata/.trivyignore.yaml",
				severities: []dbTypes.Severity{
					dbTypes.SeverityLow,
					dbTypes.SeverityHigh,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Target: "foo/package-lock.json",
						Vulnerabilities: []types.DetectedVulnerability{
							vuln4,
							vuln6,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: vuln1,
							},
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: vuln3,
							},
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: vuln5,
							},
							{
								Type:    types.FindingTypeVulnerability,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: vuln7,
							},
						},
					},
					{
						Target: "app/Dockerfile",
						MisconfSummary: &types.MisconfSummary{
							Successes: 0,
							Failures:  1,
						},
						Misconfigurations: []types.DetectedMisconfiguration{
							misconf3,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeMisconfiguration,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: misconf1,
							},
							{
								Type:    types.FindingTypeMisconfiguration,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: misconf2,
							},
							{
								Type:    types.FindingTypeMisconfiguration,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: misconf4,
							},
						},
					},
					{
						Target: "config.yaml",
						Secrets: []types.DetectedSecret{
							secret1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeSecret,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: secret2,
							},
							{
								Type:    types.FindingTypeSecret,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: secret3,
							},
						},
					},
					{
						Target: "LICENSE.txt",
						Licenses: []types.DetectedLicense{
							license2,
							license5, // not ignored (different exception)
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:    types.FindingTypeLicense,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: license1,
							},
							{
								Type:      types.FindingTypeLicense,
								Status:    types.FindingStatusIgnored,
								Source:    "testdata/.trivyignore.yaml",
								Statement: "All license components are individually ignored",
								Finding:   license3,
							},
							{
								Type:    types.FindingTypeLicense,
								Status:  types.FindingStatusIgnored,
								Source:  "testdata/.trivyignore.yaml",
								Finding: license4,
							},
						},
					},
				},
			},
		},
		{
			name: "policy file for vulnerabilities",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1,
								vuln2, // ignored by severity
								vuln3, // ignored by check
							},
						},
					},
				},
				severities: []dbTypes.Severity{dbTypes.SeverityLow},
				policyFile: "./testdata/ignore-vuln.rego",
			},
			want: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							vuln1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeVulnerability,
								Status:    types.FindingStatusIgnored,
								Statement: "Filtered by Rego",
								Source:    "testdata/ignore-vuln.rego",
								Finding:   vuln3,
							},
						},
					},
				},
			},
		},
		{
			name: "policy file for misconfigurations",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Misconfigurations: []types.DetectedMisconfiguration{
								misconf1,
								misconf2, // passed
								misconf3, // ignored by check
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityLow,
					dbTypes.SeverityHigh,
				},
				policyFile: "./testdata/ignore-misconf.rego",
			},
			want: types.Report{
				Results: types.Results{
					{
						MisconfSummary: &types.MisconfSummary{
							Successes: 1,
							Failures:  1,
						},
						Misconfigurations: []types.DetectedMisconfiguration{
							misconf1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeMisconfiguration,
								Status:    types.FindingStatusIgnored,
								Statement: "Filtered by Rego",
								Source:    "testdata/ignore-misconf.rego",
								Finding:   misconf3,
							},
						},
					},
				},
			},
		},
		{
			name: "ignore file for licenses and secrets",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Licenses: []types.DetectedLicense{
								license1,
								license2,
							},
							Secrets: []types.DetectedSecret{
								secret1,
								secret2,
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityLow,
					dbTypes.SeverityHigh,
				},
				policyFile: "./testdata/test-ignore-policy-licenses-and-secrets.rego",
			},
			want: types.Report{
				Results: types.Results{
					{
						Licenses: []types.DetectedLicense{
							license1,
						},
						Secrets: []types.DetectedSecret{
							secret1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeSecret,
								Status:    types.FindingStatusIgnored,
								Statement: "Filtered by Rego",
								Source:    "testdata/test-ignore-policy-licenses-and-secrets.rego",
								Finding:   secret2,
							},
							{
								Type:      types.FindingTypeLicense,
								Status:    types.FindingStatusIgnored,
								Statement: "Filtered by Rego",
								Source:    "testdata/test-ignore-policy-licenses-and-secrets.rego",
								Finding:   license2,
							},
						},
					},
				},
			},
		},
		{
			name: "happy path with duplicates, one with empty fixed version",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityLow.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityLow.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2018-0001",
									PkgName:          "baz",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityHigh.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2018-0001",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2018-0002",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: "",
									},
								},
								{
									VulnerabilityID:  "CVE-2018-0002",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "04"},
									InstalledVersion: "2.0.0",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: "",
									},
								},
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
					dbTypes.SeverityHigh,
					dbTypes.SeverityUnknown,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2018-0001",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0002",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2018-0002",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityUnknown.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2018-0002",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "04"},
								InstalledVersion: "2.0.0",
								FixedVersion:     "",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityUnknown.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2018-0001",
								PkgName:          "baz",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityHigh.String(),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "happy path with duplicates and different package paths",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgPath:          "some/path/a.jar",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgPath:          "some/other/path/a.jar",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgName:          "baz",
									PkgPath:          "some/path/b.jar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityHigh.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgPath:          "some/path/b.jar",
									PkgName:          "baz",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityHigh.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0003",
									PkgPath:          "some/path/c.jar",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "04"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: "",
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0003",
									PkgName:          "bar",
									PkgPath:          "some/path/c.jar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "04"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: "",
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0003",
									PkgName:          "bar",
									PkgPath:          "some/other/path/c.jar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "05"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "",
									Vulnerability: dbTypes.Vulnerability{
										Severity: "",
									},
								},
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
					dbTypes.SeverityHigh,
					dbTypes.SeverityUnknown,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgPath:          "some/other/path/a.jar",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgPath:          "some/path/a.jar",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0003",
								PkgName:          "bar",
								PkgPath:          "some/other/path/c.jar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "05"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityUnknown.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0003",
								PkgName:          "bar",
								PkgPath:          "some/path/c.jar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "04"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityUnknown.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0002",
								PkgPath:          "some/path/b.jar",
								PkgName:          "baz",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityHigh.String(),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "ignore findings by type in policy file",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Target: "foo/package-lock.json",
							Vulnerabilities: []types.DetectedVulnerability{
								vuln1,
								vuln7, // filtered by PkgName and Type
							},
						},
						{
							Target: "LICENSE.txt",
							Licenses: []types.DetectedLicense{
								license1, // filtered by PkgName and Type
								license2,
							},
						},
					},
				},
				policyFile: "testdata/ignore-by-type.rego",
				severities: []dbTypes.Severity{
					dbTypes.SeverityLow,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Target: "foo/package-lock.json",
						Vulnerabilities: []types.DetectedVulnerability{
							vuln1,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeVulnerability,
								Status:    types.FindingStatusIgnored,
								Source:    "testdata/ignore-by-type.rego",
								Statement: "Filtered by Rego",
								Finding:   vuln7,
							},
						},
					},
					{
						Target: "LICENSE.txt",
						Licenses: []types.DetectedLicense{
							license2,
						},
						ModifiedFindings: []types.ModifiedFinding{
							{
								Type:      types.FindingTypeLicense,
								Status:    types.FindingStatusIgnored,
								Source:    "testdata/ignore-by-type.rego",
								Statement: "Filtered by Rego",
								Finding:   license1,
							},
						},
					},
				},
			},
		},
		{
			name: "happy path with duplicates and different package UIDs",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "04", SPDXID: "SPDXRef-b"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02", BOMRef: "ref-b"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "05", SPDXID: "SPDXRef-c"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01", BOMRef: "ref-a"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03", SPDXID: "SPDXRef-a"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "04", SPDXID: "SPDXRef-b"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02", BOMRef: "ref-b"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "05", SPDXID: "SPDXRef-c"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01", BOMRef: "ref-a"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo@1.2.3",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03", SPDXID: "SPDXRef-a"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.5",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo@1.2.3",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "01", BOMRef: "ref-a"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo@1.2.3",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02", BOMRef: "ref-b"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo@1.2.3",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "03", SPDXID: "SPDXRef-a"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo@1.2.3",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "04", SPDXID: "SPDXRef-b"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo@1.2.3",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "05", SPDXID: "SPDXRef-c"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.5",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "happy path with duplicates and different package IDs",
			args: args{
				report: types.Report{
					Results: types.Results{
						{
							Vulnerabilities: []types.DetectedVulnerability{
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo:1.2.3::abcdef1234567001",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0001",
									PkgID:            "foo:1.2.3::abcdef1234567002",
									PkgName:          "foo",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgID:            "bar@1.2.3",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
								{
									VulnerabilityID:  "CVE-2019-0002",
									PkgID:            "bar@1.2.3",
									PkgName:          "bar",
									PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
									InstalledVersion: "1.2.3",
									FixedVersion:     "1.2.4",
									Vulnerability: dbTypes.Vulnerability{
										Severity: dbTypes.SeverityCritical.String(),
									},
								},
							},
						},
					},
				},
				severities: []dbTypes.Severity{
					dbTypes.SeverityCritical,
					dbTypes.SeverityHigh,
					dbTypes.SeverityUnknown,
				},
			},
			want: types.Report{
				Results: types.Results{
					{
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2019-0002",
								PkgID:            "bar@1.2.3",
								PkgName:          "bar",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "03"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo:1.2.3::abcdef1234567001",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "01"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
								},
							},
							{
								VulnerabilityID:  "CVE-2019-0001",
								PkgID:            "foo:1.2.3::abcdef1234567002",
								PkgName:          "foo",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "02"},
								InstalledVersion: "1.2.3",
								FixedVersion:     "1.2.4",
								Vulnerability: dbTypes.Vulnerability{
									Severity: dbTypes.SeverityCritical.String(),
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
			fakeTime := time.Date(2020, 8, 10, 7, 28, 17, 958601, time.UTC)
			ctx := clock.With(t.Context(), fakeTime)

			var vexSources []vex.Source
			if tt.args.vexPath != "" {
				vexSources = append(vexSources, vex.Source{
					Type:     vex.TypeFile,
					FilePath: tt.args.vexPath,
				})
			}

			err := result.Filter(ctx, tt.args.report, result.FilterOptions{
				Severities:     tt.args.severities,
				VEXSources:     vexSources,
				IgnoreStatuses: tt.args.ignoreStatuses,
				IgnoreFile:     tt.args.ignoreFile,
				PolicyFile:     tt.args.policyFile,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, tt.args.report)
		})
	}
}
