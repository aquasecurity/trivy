package jdk

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

// CorrettoVersion represents an exact Amazon Corretto build tuple across all
// Corretto versioning eras:
//   - Corretto 8:          8.452.09.2       / 1:1.8.0_452.b09-2.amzn2023 -> (8, 0, 452, 0, 9, 2)
//   - Classic 11-25:       17.0.13.11.1     / 1:17.0.13+11-1.amzn2023.1  -> (17, 0, 13, 0, 11, 1)
//   - Out-of-band classic: 17.0.1.12.3      / 1:17.0.1+12-3.amzn2.1      -> (17, 0, 1, 0, 12, 3)
//   - Oct 2026+ 11-27:     17.0.21.0.10     / 1:17.0.21.0.10-1.amzn2023  -> (17, 0, 21, 0, 10, 1)
//   - Oct 2026+ patch:     17.0.21.1.2      / 1:17.0.21.1.2-1.amzn2023   -> (17, 0, 21, 1, 2, 1)
type CorrettoVersion struct {
	Major    int
	Minor    int
	Security int
	Patch    int
	Build    int
	Rev      int
}

// String formats a CorrettoVersion in unambiguous canonical form:
// "<major>.<minor>.<security>[.<patch>]+<build>-<rev>".
func (v CorrettoVersion) String() string {
	if v.Patch > 0 {
		return fmt.Sprintf("%d.%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Patch, v.Build, v.Rev)
	}
	return fmt.Sprintf("%d.%d.%d+%d-%d", v.Major, v.Minor, v.Security, v.Build, v.Rev)
}

// Compare orders two CorrettoVersions lexicographically across all 6 components.
func (v CorrettoVersion) Compare(other CorrettoVersion) int {
	if c := cmp.Compare(v.Major, other.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Minor, other.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Security, other.Security); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Patch, other.Patch); c != 0 {
		return c
	}
	if c := cmp.Compare(v.Build, other.Build); c != 0 {
		return c
	}
	return cmp.Compare(v.Rev, other.Rev)
}

// IsCorretto reports whether release metadata identifies an Amazon Corretto build.
func IsCorretto(implementor, implementorVersion string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(implementorVersion)), "corretto-") {
		return true
	}
	return strings.Contains(strings.ToLower(implementor), "amazon")
}

// ParseCorrettoRelease extracts an exact CorrettoVersion from normalized JDK
// version and <JAVA_HOME>/release implementor metadata.
func ParseCorrettoRelease(normalizedVer, implementor, implementorVersion string) (CorrettoVersion, bool) {
	if !IsCorretto(implementor, implementorVersion) {
		return CorrettoVersion{}, false
	}

	var refNums []int
	var refBuild int
	var refHasBuild bool
	if p, err := parseVersion(normalizedVer); err == nil {
		refNums = p.nums
		refBuild = p.build
		refHasBuild = p.hasBuild
	}
	var refPatch int
	if len(refNums) >= 4 {
		refPatch = refNums[3]
	}

	impVer := strings.TrimSpace(implementorVersion)
	if len(impVer) > len("corretto-") && strings.EqualFold(impVer[:len("corretto-")], "corretto-") {
		raw := impVer[len("corretto-"):]
		raw, _, _ = strings.Cut(raw, "-")
		if nums, ok := parseDotInts(raw); ok {
			switch len(nums) {
			case 4:
				if nums[0] == 8 {
					return CorrettoVersion{
						Major:    8,
						Security: nums[1],
						Build:    nums[2],
						Rev:      nums[3],
					}, true
				}
			case 5:
				isNewScheme := false
				switch {
				case refPatch > 0 && nums[3] == refPatch:
					isNewScheme = true
				case nums[3] == 0:
					isNewScheme = true
				case refHasBuild && nums[3] == refBuild && nums[4] != refBuild:
					isNewScheme = false
				case refHasBuild && nums[4] == refBuild && nums[3] != refBuild:
					isNewScheme = true
				case refPatch > 0:
					isNewScheme = true
				}
				if isNewScheme {
					return CorrettoVersion{
						Major:    nums[0],
						Minor:    nums[1],
						Security: nums[2],
						Patch:    nums[3],
						Build:    nums[4],
						Rev:      1,
					}, true
				}
				return CorrettoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Build:    nums[3],
					Rev:      nums[4],
				}, true
			case 6:
				return CorrettoVersion{
					Major:    nums[0],
					Minor:    nums[1],
					Security: nums[2],
					Patch:    nums[3],
					Build:    nums[4],
					Rev:      nums[5],
				}, true
			}
		}
	}

	if len(refNums) >= 1 && refNums[0] >= 8 {
		cv := CorrettoVersion{
			Major: refNums[0],
			Build: refBuild,
			Rev:   1,
		}
		if len(refNums) >= 2 {
			cv.Minor = refNums[1]
		}
		if len(refNums) >= 3 {
			cv.Security = refNums[2]
		}
		if len(refNums) >= 4 {
			cv.Patch = refNums[3]
		}
		return cv, true
	}

	return CorrettoVersion{}, false
}

// ParseCorrettoRPMVersion converts an Amazon Linux ALAS RPM fixed version for
// java-*-amazon-corretto into a canonical CorrettoVersion.
func ParseCorrettoRPMVersion(rpmVer string) (CorrettoVersion, bool) {
	s := strings.TrimSpace(rpmVer)
	if _, afterEpoch, hasEpoch := strings.Cut(s, ":"); hasEpoch {
		s = afterEpoch
	}
	verPart, relPart, hasDash := strings.Cut(s, "-")
	if !hasDash || verPart == "" {
		return CorrettoVersion{}, false
	}
	rev := 1
	if digits := leadingNumeric(relPart); digits != "" {
		if r, err := strconv.Atoi(digits); err == nil {
			rev = r
		}
	}

	if after8, ok := strings.CutPrefix(verPart, "1.8.0_"); ok {
		updStr, buildStr, hasB := strings.Cut(after8, ".b")
		if !hasB || !isAllDigits(updStr) || !isAllDigits(buildStr) {
			return CorrettoVersion{}, false
		}
		upd, err1 := strconv.Atoi(updStr)
		bld, err2 := strconv.Atoi(buildStr)
		if err1 != nil || err2 != nil {
			return CorrettoVersion{}, false
		}
		return CorrettoVersion{
			Major:    8,
			Security: upd,
			Build:    bld,
			Rev:      rev,
		}, true
	}

	if base, buildStr, hasPlus := strings.Cut(verPart, "+"); hasPlus {
		nums, ok := parseDotInts(base)
		if !ok || len(nums) < 3 || len(nums) > 4 || !isAllDigits(buildStr) {
			return CorrettoVersion{}, false
		}
		bld, err := strconv.Atoi(buildStr)
		if err != nil {
			return CorrettoVersion{}, false
		}
		cv := CorrettoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Build:    bld,
			Rev:      rev,
		}
		if len(nums) == 4 {
			cv.Patch = nums[3]
		}
		return cv, true
	}

	if nums, ok := parseDotInts(verPart); ok && len(nums) == 5 {
		return CorrettoVersion{
			Major:    nums[0],
			Minor:    nums[1],
			Security: nums[2],
			Patch:    nums[3],
			Build:    nums[4],
			Rev:      rev,
		}, true
	}

	return CorrettoVersion{}, false
}

func parseDotInts(s string) ([]int, bool) {
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if !isAllDigits(p) {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func leadingNumeric(s string) string {
	var i int
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
