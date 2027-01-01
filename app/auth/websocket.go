package authplugins

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/winhowes/AuthTranslator/internal/endpoint"
	"golang.org/x/net/http/httpguts"
)

// WantsWebSocket identifies an attempted HTTP/1.1 upgrade. The proxy checks
// the complete handshake before adding any upstream credentials.
func WantsWebSocket(r *http.Request) bool {
	return r.Method == http.MethodGet && r.ProtoMajor == 1 && r.ProtoMinor == 1 &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// WebSocketSource lets a browser supply the same credential as a header
// client. A cookie is ambient authority, so require a trusted page origin
// and never use it for an ordinary HTTP request.
type WebSocketSource struct {
	WebSocketCookie  string   `json:"websocket_cookie"`
	WebSocketOrigins []string `json:"websocket_origins"`
	origins          map[string]struct{}
}

// PrepareWebSocket validates an optional source once per configuration.
func (s *WebSocketSource) PrepareWebSocket(params map[string]any, header string) error {
	if !HasParam(params, "websocket_cookie") && !HasParam(params, "websocket_origins") {
		return nil
	}
	if !httpguts.ValidHeaderFieldName(s.WebSocketCookie) || len(s.WebSocketOrigins) == 0 {
		return errors.New("set a valid websocket_cookie name and at least one websocket_origins entry")
	}
	if strings.EqualFold(header, "Cookie") || strings.EqualFold(header, "Origin") {
		return errors.New("websocket_cookie needs a credential header distinct from Cookie and Origin")
	}
	s.origins = make(map[string]struct{}, len(s.WebSocketOrigins))
	for _, raw := range s.WebSocketOrigins {
		origin := pageOrigin(strings.TrimSuffix(raw, "/"))
		if origin == "" {
			return errors.New("websocket_origins requires HTTP or HTTPS origins without paths or wildcards")
		}
		s.origins[origin] = struct{}{}
	}
	return nil
}

// Compare complete origins. A browser omits the default port in Origin.
func pageOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil ||
		u.Path != "" || strings.ContainsAny(raw, "?#%") || !endpoint.ValidAuthority(u, u.Hostname()) {
		return ""
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		host = strings.TrimSuffix(host, ":"+u.Port())
	}
	return u.Scheme + "://" + host
}

// Credential never falls back after an explicit but invalid header.
func (s *WebSocketSource) Credential(r *http.Request, header, prefix string) (string, bool) {
	if s.WebSocketCookie == "" || len(r.Header.Values(header)) > 0 {
		return Credential(r, header, prefix)
	}
	return s.CookieToken(r)
}

// CookieToken accepts exactly one matching cookie across all Cookie fields.
// Parse only that pair. An unrelated cookie can have a different format.
func (s *WebSocketSource) CookieToken(r *http.Request) (string, bool) {
	origin := r.Header.Values("Origin")
	if !WantsWebSocket(r) || len(origin) != 1 {
		return "", false
	}
	if _, ok := s.origins[origin[0]]; !ok {
		if _, ok = s.origins[pageOrigin(origin[0])]; !ok {
			return "", false
		}
	}
	var value string
	for _, line := range r.Header.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			if !namedCookie(part, s.WebSocketCookie) {
				continue
			}
			cookies, err := http.ParseCookie(part)
			if value != "" || err != nil || len(cookies) != 1 || cookies[0].Value == "" || strings.ContainsAny(cookies[0].Value, " \t,") {
				return "", false
			}
			value = cookies[0].Value
		}
	}
	return value, value != ""
}

func namedCookie(pair, name string) bool {
	key, _, _ := strings.Cut(pair, "=")
	return strings.Trim(key, " \t") == name
}

// Remove the configured cookie even when a header authenticated a regular
// HTTP request. Keep unrelated cookies, including their order and quoting.
func stripCookie(h http.Header, name string) {
	lines := h.Values("Cookie")
	kept := lines[:0]
	for _, line := range lines {
		if !strings.Contains(line, name) {
			kept = append(kept, line)
			continue
		}
		var out strings.Builder
		for part := range strings.SplitSeq(line, ";") {
			part = strings.Trim(part, " \t")
			if part == "" || namedCookie(part, name) {
				continue
			}
			if out.Len() > 0 {
				out.WriteString("; ")
			}
			out.WriteString(part)
		}
		if out.Len() > 0 {
			kept = append(kept, out.String())
		}
	}
	if len(kept) == 0 {
		h.Del("Cookie")
	} else {
		clear(lines[len(kept):])
		h["Cookie"] = kept
	}
}
