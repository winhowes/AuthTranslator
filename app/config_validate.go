package main

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// validateConfig ensures the Config contains sane values before use.
func validateConfig(c *Config) error {
	names := make(map[string]struct{})
	for idx := range c.Integrations {
		i := &c.Integrations[idx]
		if i.Name == "" {
			return fmt.Errorf("integration at index %d missing name", idx)
		}
		lower := endpoint.IntegrationName(i.Name)
		if lower == "" {
			return fmt.Errorf("integration at index %d has invalid name", idx)
		}
		if _, dup := names[lower]; dup {
			return fmt.Errorf("duplicate integration name %s", i.Name)
		}
		names[lower] = struct{}{}

		if i.Destination == "" {
			return fmt.Errorf("integration %s missing destination", i.Name)
		}
		u, err := url.Parse(i.Destination)
		if err != nil || !endpoint.ValidDestination(u) {
			return fmt.Errorf("integration %s has invalid destination", i.Name)
		}
		if i.RateLimitWindow != "" {
			d, err := time.ParseDuration(i.RateLimitWindow)
			if err != nil || d <= 0 {
				return fmt.Errorf("integration %s has invalid rate_limit_window", i.Name)
			}
		}
		if i.RateLimitStrategy != "" {
			switch i.RateLimitStrategy {
			case "fixed_window", "token_bucket", "leaky_bucket":
			default:
				return fmt.Errorf("integration %s has invalid rate_limit_strategy", i.Name)
			}
		}
		if err := i.applyTransportSettings(new(http.Transport), u.Scheme); err != nil {
			return fmt.Errorf("integration %s: %w", i.Name, err)
		}
	}
	return nil
}

// Validate the same settings on file loads and programmatic updates.
// This step performs no I/O and preserves unspecified transport defaults.
func (i *Integration) applyTransportSettings(tr *http.Transport, scheme string) error {
	if i.TLSCA != "" && endpoint.TransportScheme(scheme) != "https" {
		return fmt.Errorf("tls_ca requires an HTTPS or WSS destination")
	}
	for _, timeout := range []struct {
		name, value string
		target      *time.Duration
	}{
		{"idle_conn_timeout", i.IdleConnTimeout, &tr.IdleConnTimeout},
		{"tls_handshake_timeout", i.TLSHandshakeTimeout, &tr.TLSHandshakeTimeout},
		{"response_header_timeout", i.ResponseHeaderTimeout, &tr.ResponseHeaderTimeout},
	} {
		if timeout.value == "" {
			continue
		}
		d, err := time.ParseDuration(timeout.value)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid %s", timeout.name)
		}
		*timeout.target = d
	}
	if i.MaxIdleConns < 0 {
		return fmt.Errorf("invalid max_idle_conns")
	}
	if i.MaxIdleConnsPerHost < 0 {
		return fmt.Errorf("invalid max_idle_conns_per_host")
	}
	if i.MaxIdleConns > 0 {
		tr.MaxIdleConns = i.MaxIdleConns
	}
	if i.MaxIdleConnsPerHost > 0 {
		tr.MaxIdleConnsPerHost = i.MaxIdleConnsPerHost
	}
	if i.DisableKeepAlives {
		tr.DisableKeepAlives = true
	}
	return nil
}
