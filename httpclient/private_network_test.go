package httpclient

import (
	"context"
	"errors"
	"net"
	"testing"
)

// TestPrivateNetworkReleaseNeverMetadata: the operator's private-network
// release covers RFC 1918 and fc00::/7 only; metadata literals (inside
// those ranges or not), link-local, loopback and CGNAT stay refused, in
// every encoding classifyIP flattens.
func TestPrivateNetworkReleaseNeverMetadata(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "fd12::1": true, "::ffff:10.1.2.3": true,
		"169.254.169.254": false, "169.254.10.10": false, "fd00:ec2::254": false, "100.100.100.200": false,
		"127.0.0.1": false, "::1": false, "fe80::1": false, "100.64.0.1": false, "8.8.8.8": false, "::ffff:169.254.169.254": false,
	} {
		if got := IsPrivateNetworkIP(net.ParseIP(ip)); got != want {
			t.Errorf("IsPrivateNetworkIP(%s) = %v, want %v", ip, got, want)
		}
	}
	lookup := func(name string) ([]net.IP, error) {
		switch name {
		case "private.example.com":
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		case "mixed.example.com":
			return []net.IP{net.ParseIP("10.1.2.3"), net.ParseIP("169.254.169.254")}, nil
		case "missing.example.com":
			return nil, errors.New("no such host")
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	ctx := context.Background()
	if err := CheckTenantHost(ctx, "private.example.com", lookup); err == nil {
		t.Fatal("CheckTenantHost passed a private answer")
	}
	if err := CheckPrivateNetworkHost(ctx, "private.example.com", lookup); err != nil {
		t.Fatalf("CheckPrivateNetworkHost refused a private answer: %v", err)
	}
	for _, h := range []string{"mixed.example.com", "missing.example.com", "localhost", "metadata.google.internal", "169.254.169.254", "127.0.0.1"} {
		if err := CheckPrivateNetworkHost(ctx, h, lookup); err == nil {
			t.Errorf("CheckPrivateNetworkHost passed %s", h)
		}
	}
	if err := CheckPrivateNetworkHost(ctx, "public.example.com", lookup); err != nil {
		t.Fatalf("public answer refused: %v", err)
	}
	// An operator-listed host is often named like an internal one: a
	// .internal name or a single label passes on its private answer, never
	// for a tenant destination.
	internalNames := func(name string) ([]net.IP, error) {
		switch name {
		case "ghes.corp.internal", "ghes":
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		case "loop.corp.internal":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	for _, h := range []string{"ghes.corp.internal", "ghes"} {
		if err := CheckPrivateNetworkHost(ctx, h, internalNames); err != nil {
			t.Errorf("CheckPrivateNetworkHost refused operator-listed %s: %v", h, err)
		}
		if err := CheckTenantHost(ctx, h, internalNames); err == nil {
			t.Errorf("CheckTenantHost passed %s", h)
		}
	}
	if err := CheckPrivateNetworkHost(ctx, "loop.corp.internal", internalNames); err == nil {
		t.Error("CheckPrivateNetworkHost passed an internal name answering loopback")
	}
}
