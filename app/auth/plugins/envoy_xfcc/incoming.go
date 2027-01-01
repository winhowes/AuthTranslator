package envoy_xfcc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-json-experiment/json/jsontext"
	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
)

type inParams struct {
	AllowedURIs      []string `json:"allowed_uris"`
	AllowedURIPrefix []string `json:"allowed_uri_prefixes"`
	Header           string   `json:"header"`
	IgnoredURIs      []string `json:"ignored_uris"`
	ignored          map[string]bool
	allowed          map[string]bool
}

type EnvoyXFCCAuth struct{}

func (p *inParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}}
}

func (e *EnvoyXFCCAuth) Name() string { return "envoy_xfcc" }

func (e *EnvoyXFCCAuth) RequiredParams() []string { return []string{} }

func (e *EnvoyXFCCAuth) OptionalParams() []string {
	return []string{"allowed_uris", "allowed_uri_prefixes", "header", "ignored_uris"}
}

func (e *EnvoyXFCCAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	cfg, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if cfg.Header == "" {
		cfg.Header = "X-Forwarded-Client-Cert"
	}
	if !httpguts.ValidHeaderFieldName(cfg.Header) {
		return nil, errors.New("invalid XFCC header")
	}
	for _, prefix := range cfg.AllowedURIPrefix {
		base, slash := strings.CutSuffix(prefix, "/")
		if !slash || !authplugins.ValidIdentityURI(base) {
			return nil, errors.New("XFCC prefixes must be complete identity URIs followed by /")
		}
	}
	cfg.ignored = make(map[string]bool, len(cfg.IgnoredURIs))
	for _, uri := range cfg.IgnoredURIs {
		if !authplugins.ValidIdentityURI(uri) {
			return nil, errors.New("invalid ignored XFCC URI")
		}
		cfg.ignored[uri] = true
	}
	cfg.allowed = make(map[string]bool, len(cfg.AllowedURIs))
	for _, uri := range cfg.AllowedURIs {
		if !authplugins.ValidIdentityURI(uri) {
			return nil, errors.New("invalid allowed XFCC URI")
		}
		cfg.allowed[uri] = true
	}
	return cfg, nil
}

func (e *EnvoyXFCCAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	_, ok := e.AuthenticateCaller(ctx, r, p)
	return ok
}

func (e *EnvoyXFCCAuth) AuthenticateCaller(ctx context.Context, r *http.Request, p any) (string, bool) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		logAuthFailure(ctx, r, "", "invalid_params")
		return "", false
	}
	identity, ok := extractCallerIdentityFromValues(r.Header.Values(cfg.Header), cfg)
	if !ok {
		logAuthFailure(ctx, r, cfg.Header, "authentication_failed")
	}
	return identity, ok
}

func (e *EnvoyXFCCAuth) Identify(r *http.Request, p interface{}) (string, bool) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return "", false
	}
	return extractCallerIdentityFromValues(r.Header.Values(cfg.Header), cfg)
}

func (e *EnvoyXFCCAuth) StripAuth(r *http.Request, p interface{}) {
	cfg, ok := p.(*inParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func logAuthFailure(ctx context.Context, r *http.Request, header, reason string) {
	attrs := []any{
		"reason", reason,
	}
	if header != "" {
		// Never log client-supplied certificate material or identifiers.
		count := 0
		if r != nil {
			count = len(r.Header.Values(header))
		}
		attrs = append(attrs, "configured_header", header, "value_count", count)
	}
	authplugins.Logger().WarnContext(ctx, "envoy_xfcc authentication failed", attrs...)
}

func extractCallerIdentityFromValues(values []string, cfg *inParams) (string, bool) {
	var format xfccHeaderFormat
	ids := identities{cfg: cfg}
	for _, raw := range values {
		current := detectHeaderFormat(raw)
		if current == headerFormatUnknown || format != headerFormatUnknown && current != format {
			return "", false
		}
		format = current
		if format == headerFormatJSON {
			if !ids.readJSON(raw) {
				return "", false
			}
		} else if !utf8.ValidString(raw) || !ids.readText(raw) {
			return "", false
		}
	}
	if !authplugins.ValidIdentityURI(ids.caller) || !isAllowedIdentity(ids.caller, cfg) {
		return "", false
	}
	if format == headerFormatText {
		// A small substring can otherwise keep a whole PEM header alive.
		return strings.Clone(ids.caller), true
	}
	return ids.caller, true
}

// Apply the same uniqueness rule to every URI SAN across certificates
// and header lines. Ignored identities are explicit, exact configuration.
type identities struct {
	cfg    *inParams
	caller string
}

func (ids *identities) add(uri string) bool {
	if ids.cfg.ignored[uri] {
		return true
	}
	if uri == "" || ids.caller != "" {
		return false
	}
	ids.caller = uri
	return true
}

type xfccHeaderFormat int

const (
	headerFormatUnknown xfccHeaderFormat = iota
	headerFormatText
	headerFormatJSON
)

func detectHeaderFormat(raw string) xfccHeaderFormat {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return headerFormatUnknown
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return headerFormatJSON
	}
	return headerFormatText
}

// Envoy sends a JSON array of certificates. Also accept a single object.
// Skip certificate and chain values in place while validating their JSON.
func (ids *identities) readJSON(raw string) bool {
	d := jsontext.NewDecoder(bytes.NewBufferString(strings.TrimSpace(raw)))
	t, err := d.ReadToken()
	if err != nil {
		return false
	}
	array := t.Kind() == '['
	for {
		if array {
			t, err = d.ReadToken()
			if err != nil {
				return false
			}
			if t.Kind() == ']' {
				break
			}
		}
		if t.Kind() != '{' || !ids.readCertificate(d) {
			return false
		}
		if !array {
			break
		}
	}
	_, err = d.ReadToken()
	return err == io.EOF
}

func (ids *identities) readCertificate(d *jsontext.Decoder) bool {
	seen := false
	for {
		key, err := d.ReadToken()
		if err != nil {
			return false
		}
		if key.Kind() == '}' {
			return true
		}
		if !strings.EqualFold(key.String(), "uri") {
			if d.SkipValue() != nil {
				return false
			}
			continue
		}
		// Even case-distinct URI keys would give ambiguous instructions.
		if seen || !ids.readURIs(d) {
			return false
		}
		seen = true
	}
}

func (ids *identities) readURIs(d *jsontext.Decoder) bool {
	t, err := d.ReadToken()
	if err != nil {
		return false
	}
	if t.Kind() != '[' {
		return t.Kind() == '"' && ids.add(t.String())
	}
	for {
		t, err = d.ReadToken()
		if err != nil {
			return false
		}
		if t.Kind() == ']' {
			return true
		}
		if t.Kind() != '"' || !ids.add(t.String()) {
			return false
		}
	}
}

// Both commas and semicolons separate fields outside a quoted value.
// Parse each line independently so quotes cannot obscure another line.
func (ids *identities) readText(raw string) bool {
	start := 0
	quoted, escaped, closed := false, false, false
	for i, r := range raw {
		switch {
		case escaped:
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			if !quoted {
				// Only a complete quoted value may contain separators.
				_, before, ok := strings.Cut(raw[start:i], "=")
				if !ok || strings.TrimSpace(before) != "" {
					return false
				}
			}
			quoted = !quoted
			closed = !quoted
		case !quoted && (r == ';' || r == ','):
			if !ids.readField(raw[start:i]) {
				return false
			}
			start = i + 1
			closed = false
		case closed && r != ' ' && r != '\t':
			return false
		}
	}
	return !quoted && ids.readField(raw[start:])
}

func (ids *identities) readField(field string) bool {
	key, value, ok := strings.Cut(field, "=")
	key = strings.TrimSpace(key)
	if !ok || key == "" {
		return false
	}
	if !strings.EqualFold(key, "URI") {
		return true
	}
	uri, ok := decodeFieldValue(value)
	return ok && ids.add(uri)
}

func decodeFieldValue(v string) (string, bool) {
	value := strings.TrimSpace(v)
	if value == "" {
		return "", false
	}
	if !strings.HasPrefix(value, "\"") {
		return value, true
	}
	if len(value) < 2 || !strings.HasSuffix(value, "\"") {
		return "", false
	}
	inner := value[1 : len(value)-1]
	var b strings.Builder
	escaped := false
	for _, r := range inner {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		b.WriteRune(r)
	}
	if escaped {
		return "", false
	}
	return b.String(), true
}

func isAllowedIdentity(uri string, cfg *inParams) bool {
	if cfg.allowed[uri] {
		return true
	}
	for _, prefix := range cfg.AllowedURIPrefix {
		if strings.HasPrefix(uri, prefix) {
			return true
		}
	}
	return false
}

func init() {
	authplugins.RegisterIncoming(&EnvoyXFCCAuth{})
}
