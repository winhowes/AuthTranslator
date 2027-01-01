package endpoint

import (
	"net/url"
	"strings"
	"testing"
)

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
