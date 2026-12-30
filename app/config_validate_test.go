package main

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

func TestValidateConfig(t *testing.T) {
	good := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex"}}}
	if err := validateConfig(&good); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	bad := Config{Integrations: []Integration{{Destination: "http://ex"}}}
	if err := validateConfig(&bad); err == nil {
		t.Fatalf("expected error for missing name")
	}
}

func TestValidateConfigBadTimeout(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", IdleConnTimeout: "not"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid timeout")
	}
}

func TestValidateConfigBadHandshakeTimeout(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", TLSHandshakeTimeout: "bad"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid handshake timeout")
	}
}

func TestValidateConfigBadResponseTimeout(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", ResponseHeaderTimeout: "nope"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid response header timeout")
	}
}

func TestValidateConfigBadName(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "bad name", Destination: "http://ex"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid name")
	}
}

func TestValidateConfigDuplicateName(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "dup", Destination: "http://ex"}, {Name: "DUP", Destination: "http://ex"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for duplicate name")
	}
}

func TestValidateConfigBadDestination(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "example.com"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid destination")
	}
}

func TestValidateConfigBadIdleConns(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", MaxIdleConns: -1}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid max idle conns")
	}

	c = Config{Integrations: []Integration{{Name: "b", Destination: "http://ex", MaxIdleConnsPerHost: -2}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid max idle conns per host")
	}
}

func TestValidateConfigMissingDestination(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for missing destination")
	}
}

func TestValidateConfigBadRateLimitWindow(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", RateLimitWindow: "bad"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid rate limit window")
	}

	c = Config{Integrations: []Integration{{Name: "b", Destination: "http://ex", RateLimitWindow: "0"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for nonpositive rate limit window")
	}
}

func TestValidateConfigNegativeTimeouts(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "c", Destination: "http://ex", IdleConnTimeout: "-1s"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for negative idle_conn_timeout")
	}

	c = Config{Integrations: []Integration{{Name: "d", Destination: "http://ex", TLSHandshakeTimeout: "-1s"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for negative tls_handshake_timeout")
	}

	c = Config{Integrations: []Integration{{Name: "e", Destination: "http://ex", ResponseHeaderTimeout: "-1s"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for negative response_header_timeout")
	}
}

func TestValidateConfigBadRateLimitStrategy(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", RateLimitStrategy: "bogus_strategy"}}}
	if err := validateConfig(&c); err == nil {
		t.Fatalf("expected error for invalid rate_limit_strategy")
	}
}

func TestValidateConfigGoodRateLimitStrategy(t *testing.T) {
	for _, strat := range []string{"token_bucket", "leaky_bucket", "fixed_window"} {
		c := Config{Integrations: []Integration{{Name: "a", Destination: "http://ex", RateLimitStrategy: strat}}}
		if err := validateConfig(&c); err != nil {
			t.Fatalf("unexpected error for %s: %v", strat, err)
		}
	}
}

func TestValidateConfigAllowsDotsAndUnderscores(t *testing.T) {
	c := Config{Integrations: []Integration{{Name: "with.dot_and-name", Destination: "http://ex"}}}
	if err := validateConfig(&c); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateConfigAllowsWildcardDestinations(t *testing.T) {
	good := Config{Integrations: []Integration{{Name: "wild", Destination: "https://*.example.com"}}}
	if err := validateConfig(&good); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	goodPort := Config{Integrations: []Integration{{Name: "wildport", Destination: "https://*.example.com:8443"}}}
	if err := validateConfig(&goodPort); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateConfigRejectsInvalidWildcardDestinations(t *testing.T) {
	tests := []string{
		"https://example.com/*",
		"https://example.com/path*",
		"https://*",
	}
	for _, dest := range tests {
		c := Config{Integrations: []Integration{{Name: "badwild", Destination: dest}}}
		if err := validateConfig(&c); err == nil {
			t.Fatalf("expected error for destination %s", dest)
		}
	}
}

func TestConfigDestinationProtocols(t *testing.T) {
	for _, tc := range []struct {
		url   string
		valid bool
	}{
		{"ws://service:3000/feed", true}, {"wss://*.example.com/v1", true},
		{"file:///tmp/no", false}, {"ftp://example.com", false}, {"wss://:443", false},
		{"ws://user:pass@example.com", false}, {"wss://example.com/#fragment", false},
	} {
		i := Integration{Name: "test", Destination: tc.url}
		c := Config{Integrations: []Integration{i}}
		if (validateConfig(&c) == nil) != tc.valid || (prepareIntegration(&i) == nil) != tc.valid {
			t.Errorf("unexpected validation result for %s", tc.url)
		}
	}
}

func TestDestinationSchemeSchemaMatchesRuntime(t *testing.T) {
	raw, err := os.ReadFile("../schemas/config.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Definitions map[string]struct {
			Properties map[string]struct{ Pattern string }
		}
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(schema.Definitions["integration"].Properties["destination"].Pattern)
	for _, scheme := range []string{"http", "HTTPS", "ws", "wss", "WsS", "w", "wsx", "ftp", "file"} {
		dest := scheme + "://example.com/v1"
		i := Integration{Name: "test", Destination: dest}
		allowed := validateConfig(&Config{Integrations: []Integration{i}}) == nil
		if pattern.MatchString(dest) != allowed {
			t.Errorf("schema and proxy disagree on %s", dest)
		}
	}
}
