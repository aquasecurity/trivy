package lock

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/conda/lock"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func init() {
	analyzer.RegisterAnalyzer(&lockAnalyzer{})
}

const version = 1

type lockAnalyzer struct{}

func (a lockAnalyzer) Analyze(ctx context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	res, err := language.Analyze(ctx, types.CondaLock, input.FilePath, input.Content, lock.NewParser())
	if err != nil {
		return nil, xerrors.Errorf("unable to parse conda lock file: %w", err)
	}
	return res, nil
}

func (a lockAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	base := filepath.Base(filePath)
	if base == types.CondaLockYml || base == types.CondaLockYaml {
		return true
	}
	// Match explicit lock files produced by `conda-lock -k explicit` (e.g. conda-linux-64.lock).
	suffix, ok := strings.CutPrefix(base, "conda-")
	if !ok {
		return false
	}
	name, ok := strings.CutSuffix(suffix, ".lock")
	return ok && name != ""
}

func (a lockAnalyzer) Type() analyzer.Type {
	return analyzer.TypeCondaLock
}

func (a lockAnalyzer) Version() int {
	return version
}
