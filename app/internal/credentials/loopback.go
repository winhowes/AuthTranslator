package credentials

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// LoopbackHost limits cleartext credentials to local development services.
// Check the configured host here and the actual dial target in LoopbackOnly.
func LoopbackHost(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") || net.ParseIP(host).IsLoopback()
}

// LoopbackOnly is a net.Dialer.Control hook. It runs before connecting,
// once per candidate address, including IPv4/IPv6 fallback attempts.
func LoopbackOnly(_, address string, _ syscall.RawConn) error {
	peer, err := netip.ParseAddrPort(address)
	if err != nil || !peer.Addr().IsLoopback() {
		return errors.New("local credential endpoint requires a loopback address")
	}
	return nil
}

func loopbackHTTP(u *url.URL) bool {
	return u != nil && u.Scheme == "http" && LoopbackHost(u.Hostname())
}

// Share connections between local requests without an environment proxy.
var loopbackTransport = &http.Transport{
	DialContext:     (&net.Dialer{Control: LoopbackOnly, Timeout: 30 * time.Second}).DialContext,
	IdleConnTimeout: 90 * time.Second,
}
