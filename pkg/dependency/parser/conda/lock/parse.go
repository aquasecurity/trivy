package lock

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/samber/lo"
	"golang.org/x/xerrors"
	"gopkg.in/yaml.v3"

	"github.com/aquasecurity/trivy/pkg/dependency"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
)

type lockFile struct {
	Version  int           `yaml:"version"`
	Packages []lockPackage `yaml:"package"`
}

type lockPackage struct {
	Name         string            `yaml:"name"`
	Version      string            `yaml:"version"`
	Manager      string            `yaml:"manager"`
	Category     string            `yaml:"category"`
	Dependencies map[string]string `yaml:"dependencies"`
}

// Parser parses conda explicit lock files (`conda list --explicit`, `conda-*.lock`)
// and `conda-lock.yml` files.
type Parser struct{}

func NewParser() *Parser {
	return &Parser{}
}

// Parse parses a conda lock file into packages and dependency relationships.
func (p *Parser) Parse(_ context.Context, r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, xerrors.Errorf("unable to read conda lock file: %w", err)
	}

	if isExplicitFormat(content) {
		return parseExplicit(content)
	}
	return parseLockYAML(content)
}

func isExplicitFormat(content []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return line == "@EXPLICIT"
	}
	return false
}

func parseExplicit(content []byte) ([]ftypes.Package, []ftypes.Dependency, error) {
	pkgsByID := make(map[string]ftypes.Package)
	scanner := bufio.NewScanner(bytes.NewReader(content))
	inExplicit := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inExplicit {
			if line == "@EXPLICIT" {
				inExplicit = true
				continue
			}
			break
		}

		name, ver, err := parseExplicitLine(line)
		if err != nil {
			return nil, nil, xerrors.Errorf("line %d: %w", lineNum, err)
		}
		id := packageID(name, ver)
		loc := ftypes.Location{StartLine: lineNum, EndLine: lineNum}
		if existing, ok := pkgsByID[id]; ok {
			existing.Locations = append(existing.Locations, loc)
			pkgsByID[id] = existing
			continue
		}
		pkgsByID[id] = ftypes.Package{
			ID:        id,
			Name:      name,
			Version:   ver,
			Locations: ftypes.Locations{loc},
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, xerrors.Errorf("scan conda explicit lock file: %w", err)
	}

	pkgs := lo.Values(pkgsByID)
	sort.Sort(ftypes.Packages(pkgs))
	return pkgs, nil, nil
}

func parseExplicitLine(line string) (string, string, error) {
	rawURL, _, _ := strings.Cut(line, "#")
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", "", xerrors.New("empty package URL")
	}

	pkgPath := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		pkgPath = u.Path
	}

	base := path.Base(pkgPath)
	switch {
	case strings.HasSuffix(base, ".conda"):
		base = strings.TrimSuffix(base, ".conda")
	case strings.HasSuffix(base, ".tar.bz2"):
		base = strings.TrimSuffix(base, ".tar.bz2")
	default:
		return "", "", xerrors.Errorf("unsupported conda package archive %q", base)
	}

	// Conda package filenames follow <name>-<version>-<build>, where <name> may contain hyphens.
	lastDash := strings.LastIndex(base, "-")
	if lastDash <= 0 {
		return "", "", xerrors.Errorf("invalid conda package filename %q", base)
	}
	nameAndVer := base[:lastDash]
	verDash := strings.LastIndex(nameAndVer, "-")
	if verDash <= 0 {
		return "", "", xerrors.Errorf("invalid conda package filename %q", base)
	}

	name := nameAndVer[:verDash]
	ver := nameAndVer[verDash+1:]
	if name == "" || ver == "" {
		return "", "", xerrors.Errorf("invalid conda package filename %q", base)
	}
	return name, ver, nil
}

func parseLockYAML(content []byte) ([]ftypes.Package, []ftypes.Dependency, error) {
	var lf lockFile
	if err := yaml.Unmarshal(content, &lf); err != nil {
		return nil, nil, xerrors.Errorf("unable to decode conda-lock.yml file: %w", err)
	}

	pkgsByID := make(map[string]ftypes.Package)
	idsByName := make(map[string][]string)
	rawDeps := make(map[string][]string)

	for _, entry := range lf.Packages {
		if entry.Manager != "" && entry.Manager != "conda" {
			continue
		}
		if entry.Name == "" || entry.Version == "" {
			continue
		}

		id := packageID(entry.Name, entry.Version)
		pkgsByID[id] = ftypes.Package{
			ID:      id,
			Name:    entry.Name,
			Version: entry.Version,
			Dev:     entry.Category == "dev",
		}
		if !lo.Contains(idsByName[entry.Name], id) {
			idsByName[entry.Name] = append(idsByName[entry.Name], id)
		}

		for depName := range entry.Dependencies {
			rawDeps[id] = append(rawDeps[id], depName)
		}
	}

	var deps []ftypes.Dependency
	for id, depNames := range rawDeps {
		var dependsOn []string
		for _, depName := range depNames {
			dependsOn = append(dependsOn, idsByName[depName]...)
		}
		if len(dependsOn) == 0 {
			continue
		}
		sort.Strings(dependsOn)
		dependsOn = lo.Uniq(dependsOn)
		deps = append(deps, ftypes.Dependency{
			ID:        id,
			DependsOn: dependsOn,
		})
	}

	pkgs := lo.Values(pkgsByID)
	sort.Sort(ftypes.Packages(pkgs))
	sort.Sort(ftypes.Dependencies(deps))
	return pkgs, deps, nil
}

func packageID(name, ver string) string {
	return dependency.ID(ftypes.CondaLock, name, ver)
}
