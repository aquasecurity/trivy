package python

import (
	"regexp"
	"strings"
	"unicode"
)

var normalizePkgNameRegexp = regexp.MustCompile(`[-_.]+`)

// NormalizePkgName normalizes the package name based on pep-0503 (with the option to disable conversion to lowercase).
// cf. https://peps.python.org/pep-0503/#normalized-names:
// The name should be lowercased with all runs of the characters ., -, or _ replaced with a single - character.
func NormalizePkgName(name string, inLowerCase bool) string {
	name = normalizePkgNameRegexp.ReplaceAllString(name, "-")

	// pep-0503 requires that all packages names MUST be lowercase.
	// But there are cases where the original case should be preserved (e.g. dist-info dir names).
	if inLowerCase {
		name = strings.ToLower(name)
	}
	return name
}

// SplitNameAndSpecs splits a line at the first character that is not part of
// a valid PEP 508 package name (i.e. not [a-zA-Z0-9._-]).
// Note: PEP 508 disallows leading/trailing [._-], but we accept them for simplicity.
// e.g. "eventlet!=0.18.3,!=0.20.1,>=0.18.2" -> ("eventlet", "!=0.18.3,!=0.20.1,>=0.18.2")
func SplitNameAndSpecs(line string) (string, string) {
	for i, r := range line {
		if !IsNameChar(r) {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

// IsNameChar reports whether r is a valid character in a PEP 508 package name.
// cf. https://peps.python.org/pep-0508/#names
func IsNameChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-'
}
