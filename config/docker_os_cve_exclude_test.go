package config

import (
	"slices"
	"strings"
	"testing"
)

func TestParseDockerOSCVEExclude(t *testing.T) {
	if got, _ := ParseDockerOSCVEExclude(""); !slices.Equal(got, DefaultDockerOSCVEExclude) {
		t.Errorf("empty: %q, want the default list", got)
	}
	if got, err := ParseDockerOSCVEExclude(" NONE "); err != nil || got != nil {
		t.Errorf("none: %q %v", got, err)
	}
	if got, _ := ParseDockerOSCVEExclude("Kernel-Headers,,linux-*"); !slices.Equal(got, []string{"kernel-headers", "linux-*"}) {
		t.Errorf("list: %q", got)
	}
	for _, bad := range []string{"linux-[", ",", " , "} {
		if _, err := ParseDockerOSCVEExclude(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
	// The returned default is a copy: a caller appending to it must not
	// change the next caller's list.
	got, _ := ParseDockerOSCVEExclude("")
	got[0] = "mutated"
	if DefaultDockerOSCVEExclude[0] == "mutated" {
		t.Fatal("ParseDockerOSCVEExclude returned the shared default slice")
	}
}

// A malformed hooks.docker_layer.os_cve_exclude_packages refuses the config.
func TestValidateRejectsBadDockerOSCVEExclude(t *testing.T) {
	c := &Config{Repositories: []RepositoryConfig{{Name: "npm", Format: "npm", Type: "hosted"}}}
	c.applyDefaults(t.TempDir())
	c.Hooks.DockerLayer.OSCVEExclude = "linux-libc-dev"
	if err := c.validate(); err != nil {
		t.Fatalf("control: %v", err)
	}
	c.Hooks.DockerLayer.OSCVEExclude = "linux-["
	err := c.validate()
	if err == nil || !strings.Contains(err.Error(), "os_cve_exclude_packages") {
		t.Fatalf("validate() = %v, want an os_cve_exclude_packages error", err)
	}
}
