package authplugins

import (
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidCallerID excludes the wildcard used for an unidentified caller and
// values that would be ambiguous in policy files, metrics or logs.
func ValidCallerID(id string) bool {
	return id != "" && id != "*" && utf8.ValidString(id) && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

// ValidIdentityURI accepts absolute, unambiguous workload identities.
// SPIFFE IDs use a restricted authority and path alphabet. Check the
// original value instead of normalizing it before policy matching.
func ValidIdentityURI(id string) bool {
	if rest, ok := strings.CutPrefix(id, "spiffe://"); ok {
		domain, segments, hasPath := strings.Cut(rest, "/")
		if !spiffeComponent(domain, false) {
			return false
		}
		if hasPath {
			for part := range strings.SplitSeq(segments, "/") {
				if part == "." || part == ".." || !spiffeComponent(part, true) {
					return false
				}
			}
		}
		return true
	}
	if !ValidCallerID(id) || strings.ContainsAny(id, " ?#%\\") {
		return false
	}
	u, err := url.Parse(id)
	return err == nil && u.IsAbs() && u.Scheme != "spiffe" && u.Hostname() != "" &&
		u.User == nil && u.String() == id && (u.Path == "" || path.Clean(u.Path) == u.Path)
}

func spiffeComponent(s string, allowUpper bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || allowUpper && c >= 'A' && c <= 'Z' {
			continue
		}
		return false
	}
	return s != ""
}
