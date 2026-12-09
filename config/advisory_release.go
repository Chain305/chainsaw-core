package config

import (
	"fmt"
	"regexp"
	"strings"
)

// AdvisoryRelease is the distribution release whose security advisories
// judge an apt, yum, dnf or apk repository's packages. A .deb, .rpm or
// .apk carries no reliable statement of which release it was built for,
// and the same package version can be fixed in one release and open in
// another, so the release is a property of the repository, declared by
// the operator (format_options advisory_release).
//
// Distro is canonical: debian, ubuntu, rhel, centos, rocky, almalinux,
// oracle, alpine. Release is the number the advisory feed keys on: 12,
// 22.04, 9, 3.20, edge.
type AdvisoryRelease struct {
	Distro  string
	Release string
}

// String renders the canonical "<distro>:<release>" form.
func (a AdvisoryRelease) String() string {
	if a.Distro == "" {
		return ""
	}
	return a.Distro + ":" + a.Release
}

var (
	debianCodenames = map[string]string{
		"wheezy": "7", "jessie": "8", "stretch": "9", "buster": "10",
		"bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
	}
	ubuntuCodenames = map[string]string{
		"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04",
		"jammy": "22.04", "mantic": "23.10", "noble": "24.04", "oracular": "24.10",
		"plucky": "25.04", "questing": "25.10",
	}
	majorRE  = regexp.MustCompile(`^[0-9]{1,2}$`)
	ubuntuRE = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)
	alpineRE = regexp.MustCompile(`^3\.[0-9]{1,2}$`)
)

// advisoryDistrosByFormat lists the distros each format accepts. A distro
// missing here has no advisory source this build reads (fedora, amazon,
// suse), so naming one is refused rather than silently assessed as clean.
var advisoryDistrosByFormat = map[string][]string{
	"apt": {"debian", "ubuntu"},
	"yum": {"rhel", "centos", "rocky", "almalinux", "oracle"},
	"dnf": {"rhel", "centos", "rocky", "almalinux", "oracle"},
	"apk": {"alpine"},
}

// ParseAdvisoryRelease validates and canonicalises a repository's
// advisory_release for its format. Accepted forms:
//
//	apt      debian:<codename|N>   ubuntu:<codename|YY.MM>
//	yum/dnf  rhel|centos|rocky|almalinux|oracle:<major>   (alma is almalinux)
//	apk      [alpine:][v]3.N   or   [alpine:]edge
//
// Any other value is an error: an unknown release would look up an
// advisory bucket that does not exist and report every package clean.
func ParseAdvisoryRelease(format, raw string) (AdvisoryRelease, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	value := strings.ToLower(strings.TrimSpace(raw))
	allowed, ok := advisoryDistrosByFormat[format]
	if !ok {
		return AdvisoryRelease{}, fmt.Errorf("advisory_release is only read on apt, yum, dnf and apk repositories, not %q", format)
	}
	distro, release, found := strings.Cut(value, ":")
	if !found {
		if format != "apk" {
			return AdvisoryRelease{}, fmt.Errorf("advisory_release %q must be <distro>:<release>, e.g. %s", raw, advisoryExample(format))
		}
		distro, release = "alpine", value
	}
	if distro == "alma" {
		distro = "almalinux"
	}
	supported := false
	for _, d := range allowed {
		supported = supported || d == distro
	}
	if !supported {
		return AdvisoryRelease{}, fmt.Errorf("advisory_release distro %q is not supported on %s repositories (supported: %s)", distro, format, strings.Join(allowed, ", "))
	}
	out := AdvisoryRelease{Distro: distro}
	switch distro {
	case "debian":
		if n, ok := debianCodenames[release]; ok {
			release = n
		}
		if !majorRE.MatchString(release) {
			return AdvisoryRelease{}, fmt.Errorf("advisory_release %q: debian release must be a codename (bookworm) or a major number (12)", raw)
		}
	case "ubuntu":
		if n, ok := ubuntuCodenames[release]; ok {
			release = n
		}
		if !ubuntuRE.MatchString(release) {
			return AdvisoryRelease{}, fmt.Errorf("advisory_release %q: ubuntu release must be a codename (jammy) or YY.MM (22.04)", raw)
		}
	case "alpine":
		release = strings.TrimPrefix(release, "v")
		if release != "edge" && !alpineRE.MatchString(release) {
			return AdvisoryRelease{}, fmt.Errorf("advisory_release %q: alpine release must be a branch (v3.20, 3.20) or edge", raw)
		}
	default: // rhel family and oracle: the major release
		if !majorRE.MatchString(release) {
			return AdvisoryRelease{}, fmt.Errorf("advisory_release %q: %s release must be the major number (9)", raw, distro)
		}
	}
	out.Release = release
	return out, nil
}

func advisoryExample(format string) string {
	if format == "apt" {
		return "debian:bookworm or ubuntu:22.04"
	}
	return "rocky:9 or oracle:8"
}

// AdvisoryReleaseValue is the raw advisory_release of the repository's
// format block, "" when unset.
func (r RepositoryConfig) AdvisoryReleaseValue() string {
	switch strings.ToLower(strings.TrimSpace(r.Format)) {
	case "apt":
		if r.APT != nil {
			return strings.TrimSpace(r.APT.AdvisoryRelease)
		}
	case "yum", "dnf":
		if r.Yum != nil {
			return strings.TrimSpace(r.Yum.AdvisoryRelease)
		}
	case "apk":
		if r.APK != nil {
			return strings.TrimSpace(r.APK.AdvisoryRelease)
		}
	}
	return ""
}
