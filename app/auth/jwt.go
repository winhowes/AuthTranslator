package authplugins

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"
	jose "github.com/golang-jwt/jwt/v5"
)

// JWTVerifier shares the same compact-JWT checks across authentication
// plugins. The library verifies the configured algorithm, signature and
// claims on every call, even when protected header bytes repeat.
type JWTVerifier struct {
	parser     *jose.Parser
	lastHeader atomic.Pointer[string]
}

// NewJWTVerifier pins the configured algorithm and enables strict decoding.
func NewJWTVerifier(algorithm string, options ...jose.ParserOption) *JWTVerifier {
	options = append(options, jose.WithValidMethods([]string{algorithm}), jose.WithStrictDecoding(), jose.WithIssuedAt())
	return &JWTVerifier{parser: jose.NewParser(options...)}
}

// Verify returns claims only after all checks succeed. The key callback
// sees a well-formed header, but its contents are still untrusted.
func (v *JWTVerifier) Verify(raw string, key jose.Keyfunc) (*JWTClaims, error) {
	if v == nil || v.parser == nil || key == nil {
		return nil, errors.New("missing JWT verifier or key source")
	}
	segment, _, _ := strings.Cut(raw, ".")
	previous := v.lastHeader.Load()
	sameHeader := previous != nil && *previous == segment
	var claims JWTClaims
	token, err := v.parser.ParseWithClaims(raw, &claims, func(t *jose.Token) (any, error) {
		if !ValidNumericDates(claims.MapClaims) {
			return nil, errors.New("invalid JWT date")
		}
		if !sameHeader && !validJWTHeader(segment, t.Header) {
			return nil, errors.New("invalid JWT header")
		}
		return key(t)
	})
	if err != nil || !token.Valid {
		return nil, errors.New("invalid JWT")
	}
	// Remember at most one small header per verifier, only after successful
	// verification. Clone the substring so it cannot retain the token.
	if !sameHeader && len(segment) <= 512 {
		copyOfHeader := strings.Clone(segment)
		v.lastHeader.Store(&copyOfHeader)
	}
	return &claims, nil
}

func validJWTHeader(segment string, fields map[string]any) bool {
	// JWTs always use base64url payloads (RFC 7797 section 7). Recognize
	// that extension only in its ordinary, encoded form.
	encoded, present := fields["b64"]
	if present && encoded != true {
		return false
	}
	if value, critical := fields["crit"]; critical {
		names, ok := value.([]any)
		if !ok || len(names) != 1 || names[0] != "b64" || !present {
			return false
		}
	}

	// The library has already parsed this JSON object. Check the original
	// bytes because its map cannot reveal duplicate names or bad Unicode.
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	return err == nil && jsontext.Value(raw).IsValid()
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
