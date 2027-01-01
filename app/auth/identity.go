package authplugins

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	jsonv2 "github.com/go-json-experiment/json"
	jose "github.com/golang-jwt/jwt/v5"
)

// ValidCallerID excludes the wildcard used for an unidentified caller and
// values that would be ambiguous in policy files, metrics or logs.
func ValidCallerID(id string) bool {
	return id != "" && id != "*" && utf8.ValidString(id) && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

// JWTClaims uses the JWT library's claim accessors and validator with a
// strict JSON decoder. Never replace malformed subject text with U+FFFD or
// let a second spelling of the same name overwrite an authenticated claim.
type JWTClaims struct{ jose.MapClaims }

func (c *JWTClaims) UnmarshalJSON(data []byte) error {
	// Decode through the optimized JSON value path, then hand the
	// original object to the JWT validator without copying its fields.
	var value any
	if err := jsonv2.Unmarshal(data, &value); err != nil {
		return err
	}
	claims, ok := value.(map[string]any)
	if !ok {
		return errors.New("expected a JWT claims object")
	}
	c.MapClaims = claims
	return nil
}

// ValidNumericDates requires a claims object and checks optional dates before
// a time conversion. Accept fractional Unix seconds in years 0001 through
// 9999. The JWT validator checks required claims, clock skew and ordering.
func ValidNumericDates(claims map[string]any) bool {
	if claims == nil {
		return false
	}
	for _, key := range []string{"exp", "nbf", "iat"} {
		raw, exists := claims[key]
		if !exists {
			continue
		}
		var seconds float64
		switch n := raw.(type) {
		case json.Number:
			var err error
			seconds, err = n.Float64()
			if err != nil {
				return false
			}
		case float64:
			seconds = n
		default:
			return false
		}
		if !(seconds >= -62135596800 && seconds < 253402300800) {
			return false
		}
	}
	return true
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
