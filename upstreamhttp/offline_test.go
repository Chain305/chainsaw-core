package upstreamhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/chain305/chainsaw-core/httpclient"
	"github.com/chain305/chainsaw-core/offline"
)

// TestSecurityGuard_WPCIO_UpstreamOfflineGated: an OfflineGated Client
// refuses before the limiter and the network while offline mode is on,
// through Do and through HTTPClient.
func TestSecurityGuard_WPCIO_UpstreamOfflineGated(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	t.Cleanup(offline.ResetForTest)
	base := httpclient.New(httpclient.OfflineExempt("test"), httpclient.WithoutSSRFGuard("test server on loopback"))
	c := New(Config{}, OfflineGated(), WithBaseClient(base))

	httpclient.SetOffline(true)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, err := c.Do(req); !errors.Is(err, httpclient.ErrOffline) {
		t.Fatalf("Do while offline: %v, want ErrOffline", err)
	}
	if _, err := c.HTTPClient().Get(srv.URL); !errors.Is(err, httpclient.ErrOffline) {
		t.Fatalf("HTTPClient while offline: %v, want ErrOffline", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("offline: %d hits, want 0", hits.Load())
	}
	httpclient.SetOffline(false)
	resp, err := c.Do(req)
	if err != nil || hits.Load() != 1 {
		t.Fatalf("online: err %v, %d hits, want 1", err, hits.Load())
	}
	resp.Body.Close()
}
