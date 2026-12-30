package credentials

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ValidEndpoint accepts HTTPS and local development services. Fixed cloud
// metadata endpoints have their own network requirements.
func ValidEndpoint(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" &&
		(strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback())
}

// Do sends a single request without inheriting cookies or following redirects.
// The caller owns the response body and must redact transport errors.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil
	return c.Do(req)
}

// Request performs one credential provider request. Never forward provider
// credentials to redirect targets or expose endpoint URLs and bodies in errors.
// Returned headers are used for the signing key cache lifetime.
func Request(client *http.Client, req *http.Request) ([]byte, http.Header, error) {
	resp, err := Do(client, req)
	if err != nil {
		if req.Context().Err() != nil {
			return nil, nil, req.Context().Err()
		}
		return nil, nil, errors.New("credential endpoint unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("credential request failed (HTTP %d)", resp.StatusCode)
	}
	const maxBody = 1 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return nil, nil, errors.New("invalid credential endpoint response")
	}
	return b, resp.Header, nil
}
