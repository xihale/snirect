package update

import (
	"strconv"
	"strings"
)

const (
	preRankAlpha  = 0
	preRankBeta   = 1
	preRankRC     = 2
	preRankStable = 3
)

type ver struct {
	major, minor, patch int
	preRank             int
	preNum              int
}

// parsePre extracts a semver prerelease tag (alpha/beta/rc + optional number)
// from the suffix after the first '-'. Non-prerelease suffixes such as
// git-describe ("12-gabc") or "dev" stay at preRankStable so a build sitting on
// v1.5.0-12-gabc is treated as 1.5.0, not as older than v1.5.0.
func parsePre(suffix string) (int, int) {
	if suffix == "" {
		return preRankStable, 0
	}
	suffix, _, _ = strings.Cut(suffix, "+")
	// Strip trailing git-describe metadata (e.g. "beta.1-3-gabc" -> "beta.1").
	token, _, _ := strings.Cut(suffix, "-")
	lower := strings.ToLower(token)

	var rank int
	var rest string
	switch {
	case strings.HasPrefix(lower, "alpha"):
		rank = preRankAlpha
		rest = lower[len("alpha"):]
	case strings.HasPrefix(lower, "beta"):
		rank = preRankBeta
		rest = lower[len("beta"):]
	case strings.HasPrefix(lower, "rc"):
		rank = preRankRC
		rest = lower[len("rc"):]
	default:
		return preRankStable, 0
	}

	if rest == "" {
		return rank, 0
	}
	if rest[0] == '.' {
		rest = rest[1:]
	} else if rest[0] < '0' || rest[0] > '9' {
		// e.g. "betafoo" is not a recognized prerelease label.
		return preRankStable, 0
	}
	if rest == "" {
		return rank, 0
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return preRankStable, 0
	}
	return rank, n
}

// parseVer takes a git-describe or release tag ("v1.5.0", "1.5.0-12-gabc",
// "android-v1.5.0-3-gabc", "ios-v0.1.0-beta.1", "0.0.0-dev") and returns the
// leading major.minor.patch plus any alpha/beta/rc prerelease rank/number.
// Extra git-describe suffixes and platform line tag prefixes are ignored so a
// build sitting on v1.5.0-12-gabc is treated as 1.5.0, not as older than v1.5.0.
func parseVer(s string) (ver, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "android-v")
	s = strings.TrimPrefix(s, "ios-v")
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return ver{}, false
	}
	head, suffix, hasDash := strings.Cut(s, "-")
	head, _, _ = strings.Cut(head, "+")
	parts := strings.Split(head, ".")
	if len(parts) == 0 || parts[0] == "" {
		return ver{}, false
	}
	var nums [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return ver{}, false
		}
		nums[i] = n
	}
	preRank, preNum := preRankStable, 0
	if hasDash {
		preRank, preNum = parsePre(suffix)
	}
	return ver{nums[0], nums[1], nums[2], preRank, preNum}, true
}

// isPrereleaseVersion reports whether s parses as an alpha/beta/rc prerelease.
func isPrereleaseVersion(s string) bool {
	v, ok := parseVer(s)
	return ok && v.preRank < preRankStable
}

// Newer reports whether latest is a higher version than current (comparing
// major.minor.patch and alpha/beta/rc prerelease ordering so
// 0.1.0-beta.1 < 0.1.0-beta.2 < 0.1.0). An unparseable current (empty,
// garbage) is treated as older than a real latest. An unparseable latest is
// never newer.
func Newer(latest, current string) bool {
	l, ok := parseVer(latest)
	if !ok {
		return false
	}
	c, ok := parseVer(current)
	if !ok {
		return true
	}
	if l.major != c.major {
		return l.major > c.major
	}
	if l.minor != c.minor {
		return l.minor > c.minor
	}
	if l.patch != c.patch {
		return l.patch > c.patch
	}
	if l.preRank != c.preRank {
		return l.preRank > c.preRank
	}
	return l.preNum > c.preNum
}
