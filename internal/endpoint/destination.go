package endpoint

import (
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
)

// TransportScheme selects the HTTP transport for a destination.
// Retain the configured scheme for wildcard and upgrade checks.
func TransportScheme(scheme string) string {
	switch scheme {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return scheme
	}
}

// ValidDestination checks a parsed route URL, including its fixed path,
// query and any host wildcards. Credentials belong in auth plugins.
func ValidDestination(u *url.URL) bool {
	scheme := TransportScheme(u.Scheme)
	if scheme != "http" && scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		strings.Contains(u.Path, "*") || strings.Contains(u.RawQuery, "*") || !ValidProxyPath(u.Path) {
		return false
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return false
	}
	host := u.Hostname()
	if last := strings.LastIndexByte(host, '*'); last >= 0 {
		// Every wildcard must be scoped below a fixed registrable domain.
		// A bare wildcard or an arbitrary suffix cannot pin the credential recipient.
		base, ok := strings.CutPrefix(host[last+1:], ".")
		if !ok {
			return false
		}
		if _, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(base)); err != nil {
			return false
		}
		host = strings.ReplaceAll(host, "*", "a")
	}
	return ValidAuthority(u, host)
}

// ValidProxyPath checks a decoded request or destination path.
func ValidProxyPath(path string) bool {
	if strings.Contains(path, "\\") || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
