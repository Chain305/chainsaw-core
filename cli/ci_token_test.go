package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestCITokenMintsFromGitHubActions: the OIDC token is requested with the
// audience and the request token, then exchanged; every call mints anew
// (the credential helper must never hand back a cached, possibly expired
// credential).
func TestCITokenMintsFromGitHubActions(t *testing.T) {
	var oidcCalls, mints atomic.Int32
	gha := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer req-tok" || r.URL.Query().Get("audience") != "https://cs.example/@acme" ||
			r.URL.Query().Get("api-version") != "2.0" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": "oidc-jwt"})
	}))
	defer gha.Close()
	cs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/auth/ci/token" || body["token"] != "oidc-jwt" || body["client_id"] != "ci-tmpl" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "OIDC token rejected"})
			return
		}
		n := mints.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "minted-" + string(rune('0'+n)), "username": "ci-tmpl", "client_id": "ci-tmpl", "expires_in": 3600})
	}))
	defer cs.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", gha.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req-tok")
	t.Setenv(ciAudienceEnv, "https://cs.example/@acme")
	t.Setenv(ciServerEnv, cs.URL)
	o := ciTokenOpts{clientID: "ci-tmpl"}

	m, err := ciMintFresh(context.Background(), o)
	if err != nil || m.Token != "minted-1" || m.Username != "ci-tmpl" {
		t.Fatalf("mint: %+v %v", m, err)
	}
	var out bytes.Buffer
	if err := runDockerCredentialHelper(context.Background(), "get", o, strings.NewReader("cs.example\n"), &out, ciMintFresh); err != nil {
		t.Fatalf("helper get: %v", err)
	}
	var cred map[string]string
	if err := json.Unmarshal(out.Bytes(), &cred); err != nil || cred["ServerURL"] != "cs.example" || cred["Username"] != "ci-tmpl" || cred["Secret"] != "minted-2" {
		t.Fatalf("helper get wrote %s (%v)", out.String(), err)
	}
	if oidcCalls.Load() != 2 || mints.Load() != 2 {
		t.Fatalf("want a fresh OIDC token and mint per call, got %d/%d", oidcCalls.Load(), mints.Load())
	}
	// A refusal surfaces the server's message, and nothing is printed.
	out.Reset()
	err = runDockerCredentialHelper(context.Background(), "get", ciTokenOpts{clientID: "other"}, strings.NewReader("cs.example\n"), &out, ciMintFresh)
	if err == nil || !strings.Contains(err.Error(), "OIDC token rejected") || out.Len() != 0 {
		t.Fatalf("refused mint: err=%v out=%q", err, out.String())
	}
	for _, a := range []string{"store", "erase"} {
		if err := runDockerCredentialHelper(context.Background(), a, o, strings.NewReader(`{"ServerURL":"x"}`), &out, ciMintFresh); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
	if err := runDockerCredentialHelper(context.Background(), "bogus", o, strings.NewReader(""), &out, ciMintFresh); err == nil {
		t.Fatal("unknown action accepted")
	}
	// Outside GitHub Actions, without --id-token-env: a clear error.
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	if _, err := ciMintFresh(context.Background(), o); err == nil || !strings.Contains(err.Error(), "id-token") {
		t.Fatalf("no OIDC source: %v", err)
	}
	// --id-token-env reads a token a CI system already provided.
	t.Setenv("MY_ID_TOKEN", "oidc-jwt")
	o.idTokenEnv = "MY_ID_TOKEN"
	if m, err := ciMintFresh(context.Background(), o); err != nil || m.Token == "" {
		t.Fatalf("--id-token-env: %+v %v", m, err)
	}
}
