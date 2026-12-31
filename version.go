package release

import (
	"regexp"
	"strconv"
	"strings"
)

var versionRE = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$`)

// Valid reports whether v is a release version such as v1.2.3 or v1.2.3-rc.1.
func Valid(v string) bool { return versionRE.MatchString(strings.TrimSpace(v)) }

// Compare orders two release versions: -1, 0 or 1. A pre-release sorts before
// its release. A build made some commits after a release (v1.2.3-4-gabc1234,
// as git describes it) sorts after that release and before the next one, so a
// server running one is not offered the release it already contains. Versions
// that are not releases at all sort first.
func Compare(a, b string) int {
	pa, oka := parse(a)
	pb, okb := parse(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := 0; i < 3; i++ {
		if pa.n[i] != pb.n[i] {
			if pa.n[i] < pb.n[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case pa.pre == pb.pre:
		switch {
		case pa.after < pb.after:
			return -1
		case pa.after > pb.after:
			return 1
		}
		return 0
	case pa.pre == "":
		return 1
	case pb.pre == "":
		return -1
	case pa.pre < pb.pre:
		return -1
	}
	return 1
}

type semver struct {
	n     [3]int
	pre   string
	after int // commits since the release, in a build made between releases
}

// afterRE is the tail git describe adds to a build made after a tag.
var afterRE = regexp.MustCompile(`(?:^|-)(\d+)-g[0-9a-f]{4,40}(?:-dirty)?$`)

func parse(v string) (semver, bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return semver{}, false
	}
	var s semver
	for i := 0; i < 3; i++ {
		s.n[i], _ = strconv.Atoi(m[i+1])
	}
	s.pre = strings.TrimSuffix(strings.TrimPrefix(m[4], "-"), "-dirty")
	if t := afterRE.FindStringSubmatch(s.pre); t != nil {
		s.after, _ = strconv.Atoi(t[1])
		s.pre = strings.TrimSuffix(s.pre, t[0])
	}
	return s, true
}
