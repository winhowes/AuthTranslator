package authplugins

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

// ValidOutgoingHeader excludes fields managed by the proxy, the HTTP
// transport and the WebSocket opening handshake.
func ValidOutgoingHeader(name string) bool {
	h := http.CanonicalHeaderKey(name)
	switch h {
	case "Host", "Origin", "Connection", "Expect", "Upgrade", "Keep-Alive", "Transfer-Encoding", "Te", "Trailer",
		"Content-Length", "Content-Type", "Content-Encoding", "Forwarded", "X-Real-Ip", "X-Tls-Client-Cn":
		return false
	}
	return httpguts.ValidHeaderFieldName(h) && !strings.HasPrefix(h, "X-At-") && !strings.HasPrefix(h, "Proxy-") &&
		!strings.HasPrefix(h, "X-Forwarded-") && !strings.HasPrefix(h, "Sec-Websocket-")
}

// BearerHeader validates the configured credential header. An explicitly
// empty prefix is useful for services that expect only the token.
func BearerHeader(header, prefix *string, params map[string]any) error {
	if *header == "" {
		*header = "Authorization"
	}
	if !HasParam(params, "prefix") {
		*prefix = "Bearer "
	}
	if !httpguts.ValidHeaderFieldName(*header) || !httpguts.ValidHeaderFieldValue(*prefix) {
		return errors.New("invalid credential header or prefix")
	}
	return nil
}

// Credential rejects ambiguous credentials instead of silently using the
// first field. Standard Basic and Bearer schemes are case-insensitive.
func Credential(r *http.Request, header, prefix string) (string, bool) {
	values := r.Header.Values(header)
	if len(values) != 1 {
		return "", false
	}
	v := values[0]
	standard := strings.EqualFold(prefix, "Bearer ") || strings.EqualFold(prefix, "Basic ")
	if standard && len(v) >= len(prefix) && strings.EqualFold(v[:len(prefix)], prefix) {
		v = strings.TrimLeft(v[len(prefix):], " ")
	} else {
		var ok bool
		if v, ok = strings.CutPrefix(v, prefix); !ok {
			return "", false
		}
	}
	// IndexByte uses optimized byte scans for long bearer credentials.
	return v, v != "" && strings.IndexByte(v, ' ') < 0 && strings.IndexByte(v, '\t') < 0 &&
		strings.IndexByte(v, '\r') < 0 && strings.IndexByte(v, '\n') < 0
}

// ValidPathSegment excludes relative paths, delimiters and controls from a
// credential inserted as a single URL path segment.
func ValidPathSegment(s string) bool {
	return s != "" && s != "." && s != ".." && utf8.ValidString(s) && !strings.ContainsAny(s, "/\\") && strings.IndexFunc(s, unicode.IsControl) < 0
}

type verifiedTokenKey struct{}
type verifiedToken struct {
	params         any
	token, subject string
}

// SetVerifiedToken records a successfully verified credential for this request.
// It lets Identify reuse the authenticated subject and explicitly configured
// OAuth token exchanges use the credential after the inbound header is stripped.
func SetVerifiedToken[T any](r *http.Request, params *T, token, subject string) {
	slot := new(atomic.Pointer[verifiedToken])
	slot.Store(&verifiedToken{params, token, subject})
	*r = *r.WithContext(context.WithValue(r.Context(), verifiedTokenKey{}, slot))
}

// ClearVerifiedToken releases the caller credential before handing the
// request to metrics and the transport, including long-lived tunnels.
func ClearVerifiedToken(r *http.Request) {
	if slot, ok := r.Context().Value(verifiedTokenKey{}).(*atomic.Pointer[verifiedToken]); ok {
		slot.Store(nil)
	}
}

func verified(ctx context.Context) *verifiedToken {
	if slot, ok := ctx.Value(verifiedTokenKey{}).(*atomic.Pointer[verifiedToken]); ok {
		return slot.Load()
	}
	return nil
}

// VerifiedSubject returns the verified subject only for the original plugin
// configuration and credential, never by decoding an unverified payload.
func VerifiedSubject[T any](r *http.Request, params *T, token string) (string, bool) {
	v := verified(r.Context())
	if v == nil || v.params != params || v.token != token || v.subject == "" {
		return "", false
	}
	return v.subject, true
}

// VerifiedToken returns a bearer credential only for the caller whose policy
// was checked. Another plugin in the chain may have supplied a different ID.
func VerifiedToken(ctx context.Context, caller string) (string, bool) {
	v := verified(ctx)
	if v == nil || v.token == "" || v.subject != caller || !ValidCallerID(caller) {
		return "", false
	}
	return v.token, true
}
