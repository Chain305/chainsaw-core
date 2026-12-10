package config

import (
	"strings"
	"testing"
)

// TestSecurityGuard_WPSD_StoredModeValidatedOnSave: an unknown docker push
// scan mode or docker OS CVE mode is refused before anything is written, so
// the settings row never holds a value the server would read as enforce.
func TestSecurityGuard_WPSD_StoredModeValidatedOnSave(t *testing.T) {
	store, org := createStore(t)
	read := func(key string) string {
		var v string
		_ = store.DB().QueryRow(`SELECT value FROM settings WHERE org_id=$1 AND key=$2`, org, key).Scan(&v)
		return v
	}
	ok := &Config{}
	ok.Hooks.DockerPush.ScanMode = "shadow"
	ok.Hooks.DockerLayer.OSCVEMode = "shadow"
	if err := SaveToStoreForOrg(store, ok, org, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, push, os string }{
		{settingDockerPushScanMode, "enforec", "shadow"},
		{settingDockerLayerOSCVEMode, "shadow", "enfroce"},
	} {
		bad := &Config{}
		bad.Hooks.DockerPush.ScanMode = tc.push
		bad.Hooks.DockerLayer.OSCVEMode = tc.os
		err := SaveToStoreForOrg(store, bad, org, false)
		if err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Fatalf("%s: save of an unknown mode = %v, want refused naming the key", tc.key, err)
		}
		if got := read(tc.key); got != "shadow" {
			t.Fatalf("%s: stored value %q after a refused save, want shadow kept", tc.key, got)
		}
	}
}
