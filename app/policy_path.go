package main

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

func cleanPath(p string) string {
	clean := path.Clean(p)
	if clean == "." {
		return ""
	}
	return strings.Trim(clean, "/")
}

func splitPath(p string) []string {
	return pathSegments(cleanPath(p))
}

func pathSegments(clean string) []string {
	if clean == "" {
		return []string{}
	}
	return strings.Split(clean, "/")
}

// Split only when a glob actually needs segments. A regex sees the decoded
// path as sent, including any trailing slash, before the upstream base path.
type policyPath struct {
	ready            bool
	raw, clean       string
	segments         []string
	encoded, escaped string
	escapedSegments  []string
}

func (p *policyPath) prepare(r *http.Request, value string) {
	if p.ready && p.raw == value {
		return
	}
	*p = policyPath{ready: true, raw: value, clean: cleanPath(value)}
	if r == nil || r.URL == nil || r.URL.RawPath == "" {
		return
	}
	raw := r.URL.EscapedPath()
	if strings.Contains(raw, "%2F") || strings.Contains(raw, "%2f") {
		p.encoded = raw
	}
}

// A literal segment cannot contain a slash. When a path has an encoded
// separator only the decoded interpretation can match an exact rule.
func (p *policyPath) canMatchExact(mode constraintMode) bool {
	return p.encoded == "" || mode == denyMode
}

// An allow rule must match both interpretations. For a denial, a match
// on either one is conclusive. Build the second view only if needed.
func (p *policyPath) needsEncoded(decoded bool, mode constraintMode) bool {
	return p.encoded != "" && (mode == allowMode && decoded || mode == denyMode && !decoded)
}

func (p *policyPath) matches(r *policyRule, mode constraintMode) bool {
	if r.regex != nil {
		matched := r.regex.MatchString(p.raw)
		if !p.needsEncoded(matched, mode) {
			return matched
		}
		if p.escaped == "" {
			// Preserve encoded separators, decoding all other escapes once.
			protected := strings.ReplaceAll(strings.ReplaceAll(p.encoded, "%2F", "%252F"), "%2f", "%252F")
			p.escaped, _ = url.PathUnescape(protected)
		}
		return r.regex.MatchString(p.escaped)
	}
	if p.segments == nil {
		p.segments = pathSegments(p.clean)
	}
	matched := matchSegments(r.source.Segments, p.segments)
	if !p.needsEncoded(matched, mode) {
		return matched
	}
	if p.escapedSegments == nil {
		p.escapedSegments = strings.Split(strings.Trim(p.encoded, "/"), "/")
		for i, part := range p.escapedSegments {
			// EscapedPath always produces valid escape sequences.
			p.escapedSegments[i], _ = url.PathUnescape(part)
		}
	}
	return matchSegments(r.source.Segments, p.escapedSegments)
}
