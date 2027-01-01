package endpoint

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func FuzzDNSLabel(f *testing.F) {
	grammar := regexp.MustCompile(`^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)
	for _, seed := range []string{"", "a", "Z9", "_", "_A-2_", "-foo", "foo-", "a--b", "a.b", "é", strings.Repeat("a", 63), strings.Repeat("a", 64)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, label string) {
		if validDNSLabel(label) != grammar.MatchString(label) {
			t.Errorf("label %q disagrees with the route grammar", label)
		}
	})
}

func TestValidAuthority(t *testing.T) {
	for _, host := range []string{"tenant.example.org", "cluster_1:443", "127.0.0.1", "[::1]:8443"} {
		u := &url.URL{Host: host}
		if !ValidAuthority(u, u.Hostname()) {
			t.Errorf("rejected %s", host)
		}
	}
	for _, host := range []string{"", "example.org:", "tenant..example", "tenant.example:0", "tenant.example:65536", "user@host", "*.example.org", "[127.0.0.1]", "[fe80::1%zone]", strings.Repeat("a.", 127) + "b"} {
		u := &url.URL{Host: host}
		if ValidAuthority(u, u.Hostname()) {
			t.Errorf("accepted invalid host %s", host)
		}
	}
}

func TestDestination(t *testing.T) {
	for _, raw := range []string{"https://example.org/base?a=1&b=2", "http://backend_1:8080", "ws://[::1]:9000/room", "wss://*.example.org/chat"} {
		u, err := url.Parse(raw)
		if err != nil || !ValidDestination(u) {
			t.Errorf("rejected %q", raw)
		}
	}
	for _, raw := range []string{"https://host/?q=%zz", "https://user@host", "ftp://host", "https://*example.org", "wss://*.com", "wss://localhost:0", "https://host/a/%2e%2e/secret", "http://host/%5c", "https://host/a%00b", "https://host:443/#fragment"} {
		u, err := url.Parse(raw)
		if err != nil || ValidDestination(u) {
			t.Errorf("expected parsed, rejected URL %q, parse error %v", raw, err)
		}
	}
}

func TestIntegrationName(t *testing.T) {
	for raw, want := range map[string]string{"": "", "events.2": "events.2", "API_PROD-v1": "api_prod-v1", "K": "k", "K": "", "k ": "", "k!": "", "key\x00": "", "foo/bar": "", "café": "", "k\xff": ""} {
		if got := IntegrationName(raw); got != want {
			t.Errorf("%q produced %q, want %q", raw, got, want)
		}
	}
}
