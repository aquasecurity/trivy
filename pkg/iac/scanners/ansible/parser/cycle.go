package parser

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aquasecurity/trivy/pkg/iac/scanners/ansible/fsutils"
	"github.com/aquasecurity/trivy/pkg/set"
)

var errCycle = errors.New("cycle detected")

// cycleGuard tracks the keys on the current chain of nested calls.
// Ansible stops recursive includes with "when" conditions,
// which are not evaluated here, so a key that is entered again is reported as a cycle.
type cycleGuard struct {
	active set.Set[string]
}

func newCycleGuard() *cycleGuard {
	return &cycleGuard{active: set.New[string]()}
}

// enter marks the key as active and returns a function that clears the mark.
// It returns errCycle if the key is already active.
func (g *cycleGuard) enter(key string) (func(), error) {
	if g.active.Contains(key) {
		return nil, fmt.Errorf("%w at %q", errCycle, key)
	}
	g.active.Append(key)
	return func() { g.active.Remove(key) }, nil
}

// enterFile is like enter, but treats paths with and without a YAML extension as the same file.
func (g *cycleGuard) enterFile(src fsutils.FileSource) (func(), error) {
	key := src.Path
	if isYAMLFile(key) {
		key = strings.TrimSuffix(key, filepath.Ext(key))
	}
	return g.enter(key)
}
