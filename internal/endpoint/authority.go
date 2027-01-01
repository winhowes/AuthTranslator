// Package endpoint validates upstream addresses shared by the proxy and CLI.
package endpoint

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Accept the DNS label alphabet plus underscores for internal service names.
func validDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// ValidAuthority checks the DNS name or IP address and optional port.
// For a configured wildcard the proxy supplies a concrete sample hostname.
func ValidAuthority(u *url.URL, host string) bool {
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !validDNSLabel(label) {
			return false
		}
	}
	return true
}
