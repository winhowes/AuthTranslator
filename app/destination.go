package main

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// Keep the literal segments of a host pattern on the integration so
// requests can match a tenant without splitting the pattern each time.
type hostPattern []string

func compileHostPattern(raw string) hostPattern {
	return strings.Split(strings.ToLower(raw), "*")
}

func (parts hostPattern) matches(host string) bool {
	if len(parts) < 2 {
		return len(parts) == 1 && strings.EqualFold(host, parts[0])
	}
	rest, ok := strings.CutPrefix(strings.ToLower(host), parts[0])
	if !ok {
		return false
	}
	for _, segment := range parts[1 : len(parts)-1] {
		_, rest, ok = strings.Cut(rest, segment)
		if !ok {
			return false
		}
	}
	suffix := parts[len(parts)-1]
	if parts[0] == "" && suffix != "" && len(rest) == len(suffix) {
		return false
	}
	return strings.HasSuffix(rest, suffix)
}

// Both authorities have already passed numeric port validation. An
// omitted port inherits the route. Otherwise compare effective ports.
func acceptsPort(target *url.URL, supplied string) bool {
	if supplied == "" {
		return true
	}
	want := target.Port()
	if want == "" {
		want = "80"
		if endpoint.TransportScheme(target.Scheme) == "https" {
			want = "443"
		}
	}
	return strings.TrimLeft(supplied, "0") == strings.TrimLeft(want, "0")
}

func (i *Integration) resolveRequestDestination(r *http.Request) (*url.URL, error) {
	if i.wildcardHost == nil {
		return i.destinationURL, nil
	}

	headers := r.Header.Values(destinationHeader)
	if len(headers) != 1 || headers[0] == "" {
		return nil, errors.New("expected one X-AT-Destination header")
	}
	header := headers[0]

	dest, err := url.Parse(header)
	if err != nil || dest.User != nil || dest.Opaque != "" || (dest.EscapedPath() != "" && dest.EscapedPath() != "/") ||
		strings.ContainsAny(header, "?#") || !endpoint.ValidAuthority(dest, dest.Hostname()) {
		return nil, errors.New("invalid X-AT-Destination origin")
	}
	target := i.destinationURL
	if dest.Scheme != "" && !strings.EqualFold(dest.Scheme, target.Scheme) {
		return nil, errors.New("invalid X-AT-Destination header: unexpected scheme")
	}
	host := dest.Hostname()
	if !i.wildcardHost.matches(host) {
		return nil, errors.New("invalid X-AT-Destination header: host not permitted")
	}
	if !acceptsPort(target, dest.Port()) {
		return nil, errors.New("invalid X-AT-Destination header: unexpected port")
	}

	// Only the hostname varies. Use the administrator's exact port spelling
	// for routing, signatures and the HTTP Host field.
	resolved := *target
	resolved.Host = host
	if port := target.Port(); port != "" {
		resolved.Host = net.JoinHostPort(host, port)
	}
	return &resolved, nil
}

// Reject malformed queries before credentials are added. Validate the
// combined field count, including empty fields, before the reverse proxy
// could silently replace an over-limit query with an empty string.
func (i *Integration) acceptsQuery(check *requestCheck) bool {
	raw := check.r.URL.RawQuery
	if raw == "" {
		return true
	}
	if i.customQueryLimit {
		// Delegate custom limits to Go, including explicitly raised limits.
		if i.destinationFields == 0 {
			return check.parseQuery() == nil
		}
		if _, err := url.ParseQuery(i.destinationURL.RawQuery + "&" + raw); err != nil {
			return false
		}
	} else if strings.Count(raw, "&")+1+i.destinationFields > 10_000 {
		return false
	}

	if check.query != nil {
		// Reuse the policy decoder, including a previous failed parse.
		if check.queryErr != nil {
			return false
		}
		for key := range i.destinationQuery {
			if check.query.Has(key) {
				return false
			}
		}
		return true
	}

	// No policy needed the values. Validate syntax in place and only
	// unescape names if the destination has fixed keys to protect.
	if !validQueryEncoding(raw) {
		return false
	}
	if len(i.destinationQuery) > 0 {
		for field := range strings.SplitSeq(raw, "&") {
			if field == "" {
				continue
			}
			name, _, _ := strings.Cut(field, "=")
			key, _ := url.QueryUnescape(name) // escapes checked above
			if i.destinationQuery.Has(key) {
				return false
			}
		}
	}
	return true
}

func validQueryEncoding(raw string) bool {
	if strings.IndexByte(raw, ';') >= 0 {
		return false
	}
	for {
		i := strings.IndexByte(raw, '%')
		if i < 0 {
			return true
		}
		if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
			return false
		}
		raw = raw[i+3:]
	}
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'F' || 'a' <= c && c <= 'f'
}

func applyResolvedDestination(req *http.Request, dest *url.URL) {
	path, rawPath := joinProxyPath(dest, req)
	targetQuery := dest.RawQuery

	req.URL.Scheme = endpoint.TransportScheme(dest.Scheme)
	req.URL.Host = dest.Host
	req.Host = dest.Host
	req.URL.Path = path
	req.URL.RawPath = rawPath

	if targetQuery == "" || req.URL.RawQuery == "" {
		req.URL.RawQuery = targetQuery + req.URL.RawQuery
	} else {
		req.URL.RawQuery = targetQuery + "&" + req.URL.RawQuery
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", "")
	}
}

func joinProxyPath(target *url.URL, req *http.Request) (string, string) {
	if target.RawPath == "" && req.URL.RawPath == "" {
		return singleJoiningSlash(target.Path, req.URL.Path), ""
	}

	tgtEscaped := target.EscapedPath()
	reqEscaped := req.URL.EscapedPath()

	tgtHasSlash := strings.HasSuffix(tgtEscaped, "/")
	reqHasSlash := strings.HasPrefix(reqEscaped, "/")

	switch {
	case tgtHasSlash && reqHasSlash:
		return target.Path + req.URL.Path[1:], tgtEscaped + reqEscaped[1:]
	case !tgtHasSlash && !reqHasSlash:
		return target.Path + "/" + req.URL.Path, tgtEscaped + "/" + reqEscaped
	default:
		return target.Path + req.URL.Path, tgtEscaped + reqEscaped
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if a == "" || b == "" {
			return a + b
		}
		return a + "/" + b
	}
	return a + b
}
