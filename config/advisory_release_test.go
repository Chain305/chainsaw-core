package config

import "testing"

func TestParseAdvisoryRelease(t *testing.T) {
	ok := []struct{ format, raw, want string }{
		{"apt", "debian:bookworm", "debian:12"},
		{"apt", "Debian:12", "debian:12"},
		{"apt", "ubuntu:jammy", "ubuntu:22.04"},
		{"apt", "ubuntu:24.04", "ubuntu:24.04"},
		{"yum", "rocky:9", "rocky:9"},
		{"dnf", "alma:9", "almalinux:9"},
		{"dnf", "rhel:8", "rhel:8"},
		{"yum", "oracle:8", "oracle:8"},
		{"apk", "v3.20", "alpine:3.20"},
		{"apk", "alpine:3.18", "alpine:3.18"},
		{"apk", "edge", "alpine:edge"},
	}
	for _, c := range ok {
		got, err := ParseAdvisoryRelease(c.format, c.raw)
		if err != nil || got.String() != c.want {
			t.Errorf("%s %q = %q, %v; want %q", c.format, c.raw, got, err, c.want)
		}
	}
	bad := []struct{ format, raw string }{
		{"apt", "bookworm"},        // no distro
		{"apt", "rocky:9"},         // wrong family for the format
		{"apt", "debian:sid"},      // unknown codename
		{"apt", "ubuntu:22"},       // not YY.MM
		{"yum", "fedora:40"},       // no advisory source read
		{"dnf", "rhel:9.4"},        // major only
		{"apk", "3.x"},             // not a branch
		{"apk", "debian:12"},       // wrong distro
		{"npm", "debian:12"},       // not a distro format
		{"apt", "debian:12;drop"},  // junk
		{"apt", "debian:../../12"}, // junk
	}
	for _, c := range bad {
		if got, err := ParseAdvisoryRelease(c.format, c.raw); err == nil {
			t.Errorf("%s %q accepted as %q; want an error", c.format, c.raw, got)
		}
	}
}

func TestValidateRefusesBadAdvisoryRelease(t *testing.T) {
	c := Config{Repositories: []RepositoryConfig{{Name: "a", Format: "apt", Type: "hosted", APT: &APTRepoConfig{AdvisoryRelease: "debian:sid"}}}}
	c.applyDefaults(t.TempDir())
	c.Server.Admin.Username = "admin"
	if err := c.validate(); err == nil {
		t.Fatal("validate accepted advisory_release debian:sid")
	}
	c.Repositories[0].APT.AdvisoryRelease = "debian:bookworm"
	if err := c.validate(); err != nil {
		t.Fatalf("validate refused a good advisory_release: %v", err)
	}
}
