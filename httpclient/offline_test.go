package httpclient

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/chain305/chainsaw-core/offline"
)

// TestSecurityGuard_WPCIO_OfflineGatedClientNeverReachesNetwork: a gated
// client sends nothing while offline mode is on (the fake network records
// zero hits and the egress recorder sees no attempt); with it off the same
// client reaches the server; an exempt client reaches it either way.
func TestSecurityGuard_WPCIO_OfflineGatedClientNeverReachesNetwork(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	var attempts atomic.Int32
	SetEgressRecorder(func(string, string, EgressOutcome) { attempts.Add(1) })
	t.Cleanup(func() { SetEgressRecorder(nil); offline.ResetForTest() })

	gated := New(OfflineGated(), WithoutSSRFGuard("test server on loopback"))
	exempt := New(OfflineExempt("test"), WithoutSSRFGuard("test server on loopback"))
	get := func(c *http.Client) error {
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}

	SetOffline(true)
	if err := get(gated); !errors.Is(err, ErrOffline) {
		t.Fatalf("gated client while offline: err %v, want ErrOffline", err)
	}
	if hits.Load() != 0 || attempts.Load() != 0 {
		t.Fatalf("gated client while offline: %d hits, %d egress attempts, want 0", hits.Load(), attempts.Load())
	}
	if err := get(exempt); err != nil || hits.Load() != 1 {
		t.Fatalf("exempt client while offline: err %v, %d hits, want 1", err, hits.Load())
	}

	SetOffline(false)
	if err := get(gated); err != nil || hits.Load() != 2 {
		t.Fatalf("gated client online: err %v, %d hits, want 2", err, hits.Load())
	}

	// Unset by the server: CHAINSAW_OFFLINE decides.
	offline.ResetForTest()
	t.Setenv("CHAINSAW_OFFLINE", "1")
	if err := get(gated); !errors.Is(err, ErrOffline) || hits.Load() != 2 {
		t.Fatalf("CHAINSAW_OFFLINE=1 before SetOffline: err %v, %d hits", err, hits.Load())
	}
}
