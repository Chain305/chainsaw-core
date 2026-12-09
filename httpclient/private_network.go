package httpclient

import (
	"context"
	"net"
	"strings"
)

// IsPrivateNetworkIP reports whether ip is in a private network range an
// operator may release for one named destination: RFC 1918 (10/8,
// 172.16/12, 192.168/16) or IPv6 unique-local (fc00::/7), in any encoding
// classifyIP flattens. Never a metadata literal (169.254.169.254,
// fd00:ec2::254 and the others in metadataLiterals), and never loopback,
// link-local (169.254.0.0/16, fe80::/10), CGNAT or any other reserved range.
func IsPrivateNetworkIP(ip net.IP) bool {
	switch classifyIP(ip).cidr {
	case "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7":
		return true
	}
	return false
}

// WithPrivateNetwork lets a guarded client dial IsPrivateNetworkIP
// addresses, for a destination the operator (never a tenant) named, such
// as a private GitHub Enterprise Server listed in
// CHAINSAW_CI_OIDC_PRIVATE_ISSUERS. Every address refusal stands: metadata,
// link-local, loopback. The name may be single-label (it is looked up on
// the operator's search path). A target reached through a forward
// proxy is still checked by the proxy hook without this release, so it is
// refused (fail closed); exempt the host in NO_PROXY. reason is required.
func WithPrivateNetwork(reason string) DefaultOption {
	return func(c *defaultClientConfig) {
		if strings.TrimSpace(reason) != "" {
			c.privateNetwork = true
		}
	}
}

// CheckPrivateNetworkHost is CheckTenantHost for an operator-listed
// destination: every address must be public or IsPrivateNetworkIP. The
// operator named the host, so an internal-shaped name (corp.internal, a
// single label) is not refused on its name; the fixed internal names
// (localhost, metadata.google.internal, ...) still are, and a name that
// does not resolve still refuses.
func CheckPrivateNetworkHost(ctx context.Context, host string, lookup func(string) ([]net.IP, error)) error {
	return checkTenantHost(ctx, host, lookup, true)
}
