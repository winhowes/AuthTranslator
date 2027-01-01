package jwt

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// SigningOptions is shared by the outgoing JWT plugin and OAuth assertions.
type SigningOptions struct {
	Algorithm string            `json:"algorithm"`
	KeyID     string            `json:"key_id"`
	Issuer    string            `json:"issuer"`
	Subject   string            `json:"subject"`
	Audience  jose.ClaimStrings `json:"audience"`
	TTL       string            `json:"ttl"`
	Claims    map[string]any    `json:"claims"`
}

// Explicitly pin the methods available to both JWT directions and OAuth.
// The token header never selects a different family or key size.
var methods = map[string]jose.SigningMethod{
	"HS256": jose.SigningMethodHS256, "HS384": jose.SigningMethodHS384, "HS512": jose.SigningMethodHS512,
	"RS256": jose.SigningMethodRS256, "RS384": jose.SigningMethodRS384, "RS512": jose.SigningMethodRS512,
	"PS256": jose.SigningMethodPS256, "PS384": jose.SigningMethodPS384, "PS512": jose.SigningMethodPS512,
	"ES256": jose.SigningMethodES256, "ES384": jose.SigningMethodES384, "ES512": jose.SigningMethodES512,
	"EdDSA": jose.SigningMethodEdDSA,
}

// IsHMAC reports whether a supported method uses a shared secret.
func IsHMAC(alg string) bool {
	_, ok := methods[alg].(*jose.SigningMethodHMAC)
	return ok
}

// Signer caches parsed keys, never encoded tokens. It is safe for concurrent use.
type Signer struct {
	method  jose.SigningMethod
	refs    []string
	keys    keyCache
	prefix  string
	subject string
	ttl     time.Duration
	tail    string
}

// NewSigner validates all static parameters without resolving private keys.
func NewSigner(refs []string, opts SigningOptions) (*Signer, error) {
	if len(refs) == 0 {
		return nil, errors.New("missing secrets")
	}
	if opts.Algorithm == "" {
		opts.Algorithm = "HS256"
	}
	method := methods[opts.Algorithm]
	if method == nil {
		return nil, errors.New("unsupported JWT algorithm")
	}
	if opts.TTL == "" {
		opts.TTL = "5m"
	}
	ttl, err := time.ParseDuration(opts.TTL)
	if err != nil || ttl < time.Second || ttl%time.Second != 0 {
		return nil, errors.New("ttl must be a positive whole number of seconds")
	}
	claims := make(map[string]any, len(opts.Claims)+2)
	for k, v := range opts.Claims {
		switch k {
		case "iat", "exp", "jti", "nbf", "iss", "sub", "aud":
			return nil, fmt.Errorf("reserved claim %q in claims", k)
		}
		if strings.TrimSpace(k) == "" {
			return nil, errors.New("empty claim name")
		}
		claims[k] = v
	}
	if opts.Issuer != "" {
		claims["iss"] = opts.Issuer
	}
	for _, aud := range opts.Audience {
		if aud == "" {
			return nil, errors.New("empty audience")
		}
	}
	if len(opts.Audience) == 1 {
		claims["aud"] = opts.Audience[0]
	} else if len(opts.Audience) > 1 {
		claims["aud"] = opts.Audience
	}
	// Snapshot all nested values. The static fields come before the
	// per-request fields, so we can encode them once.
	static := []byte{'{'}
	if len(claims) != 0 {
		data, err := json.Marshal(claims)
		if err != nil {
			return nil, errors.New("invalid JSON claim value")
		}
		data[len(data)-1] = ','
		static = data
	}
	token := jose.New(method)
	if opts.KeyID != "" {
		token.Header["kid"] = opts.KeyID
	}
	// The header contains only strings.
	header, _ := json.Marshal(token.Header)
	// Base64 encodes three input bytes at a time. Keep up to two
	// unencoded bytes to join with the dynamic part of the same object.
	n := len(static) - len(static)%3
	return &Signer{
		method: method, refs: slices.Clone(refs), ttl: ttl, subject: opts.Subject,
		prefix: token.EncodeSegment(header) + "." + token.EncodeSegment(static[:n]),
		tail:   string(static[n:]),
	}, nil
}

// Sign creates a unique compact JWS. subject, when nonempty, is supplied by
// trusted caller-identification middleware, never by an arbitrary request header.
func (s *Signer) Sign(ctx context.Context, subject string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	secret, err := secrets.LoadRandomSecret(ctx, s.refs)
	if err != nil {
		return "", errors.New("cannot load JWT signing key")
	}
	key, err := s.keys.get(s.method.Alg(), secret, true, len(s.refs))
	if err != nil {
		return "", err
	}
	now := time.Now()
	var id [16]byte
	rand.Read(id[:])
	if subject == "" {
		subject = s.subject
	}
	// Both objects come from encoding/json. All dynamic names are reserved
	// above. Never interpolate caller or configuration strings into JSON.
	fresh, _ := json.Marshal(struct {
		IssuedAt int64  `json:"iat"`
		Expires  int64  `json:"exp"`
		ID       string `json:"jti"`
		Subject  string `json:"sub,omitempty"`
	}{now.Unix(), now.Add(s.ttl).Unix(), base64.RawURLEncoding.EncodeToString(id[:]), subject})
	// The opening brace is already in the static part. Sign the exact
	// compact input as specified by RFC 7515 section 5.1.
	payload := append([]byte(s.tail), fresh[1:]...)
	enc := base64.RawURLEncoding
	var token strings.Builder
	// Reuse the signing input in the result. Allow room for a 64-byte
	// signature (all HMAC sizes, Ed25519 and ES256), growing if needed.
	token.Grow(len(s.prefix) + enc.EncodedLen(len(payload)) + 1 + enc.EncodedLen(64))
	token.WriteString(s.prefix)
	token.WriteString(enc.EncodeToString(payload))
	signature, err := s.method.Sign(token.String(), key)
	if err != nil {
		return "", err
	}
	token.WriteByte('.')
	token.WriteString(enc.EncodeToString(signature))
	return token.String(), nil
}

// Bound the cache by the configured rotation set. Resolve references on
// every call so secret refresh and reload pick up changed key material.
type keyCache struct {
	mu     sync.Mutex
	parsed map[string]any
}

func (c *keyCache) get(alg, material string, private bool, limit int) (any, error) {
	if method, ok := methods[alg].(*jose.SigningMethodHMAC); ok {
		// An older outgoing jwt config may still point at a bearer token.
		// A credential already sent over the wire must not become a MAC key.
		if private && isCompactJWT(material) {
			return nil, errors.New("expected a JWT signing key, got a token: use the token plugin for static JWTs")
		}
		size := method.Hash.Size()
		if len(material) < size || strings.TrimSpace(material) == "" || strings.Contains(material, "-----BEGIN ") {
			return nil, fmt.Errorf("%s requires a non-PEM secret of at least %d bytes", alg, size)
		}
		return []byte(material), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.parsed[material]; ok {
		return key, nil
	}
	key, err := parsePEMKey(alg, material, private)
	if err != nil {
		return nil, err
	}
	if c.parsed == nil || len(c.parsed) >= limit {
		c.parsed = make(map[string]any)
	}
	c.parsed[material] = key
	return key, nil
}

func isCompactJWT(value string) bool {
	if strings.Count(value, ".") != 2 {
		return false
	}
	value = strings.TrimSpace(value)
	if scheme, raw, ok := strings.Cut(value, " "); ok && strings.EqualFold(scheme, "Bearer") {
		value = strings.TrimLeft(raw, " ")
	}
	encoded, _, _ := strings.Cut(value, ".")
	header, err := base64.RawURLEncoding.DecodeString(encoded)
	var h struct {
		Algorithm string `json:"alg"`
	}
	return err == nil && json.Unmarshal(header, &h) == nil && h.Algorithm != ""
}

func parsePEMKey(alg, material string, private bool) (any, error) {
	data := []byte(material)
	switch method := methods[alg].(type) {
	case *jose.SigningMethodRSA, *jose.SigningMethodRSAPSS:
		if !private {
			key, err := jose.ParseRSAPublicKeyFromPEM(data)
			if err != nil || key.N.BitLen() < 2048 {
				return nil, errors.New("RSA verification requires a PEM public key of at least 2048 bits")
			}
			return key, nil
		}
		key, err := jose.ParseRSAPrivateKeyFromPEM(data)
		if err != nil || key.N.BitLen() < 2048 {
			return nil, errors.New("RSA signing requires a PEM private key of at least 2048 bits")
		}
		return key, nil
	case *jose.SigningMethodECDSA:
		if private {
			key, err := jose.ParseECPrivateKeyFromPEM(data)
			if err == nil && key.Curve.Params().BitSize == method.CurveBits {
				return key, nil
			}
		} else {
			key, err := jose.ParseECPublicKeyFromPEM(data)
			if err == nil && key.Curve.Params().BitSize == method.CurveBits {
				return key, nil
			}
		}
		return nil, fmt.Errorf("%s requires a P-%d key", alg, method.CurveBits)
	case *jose.SigningMethodEd25519:
		if private {
			return jose.ParseEdPrivateKeyFromPEM(data)
		}
		return jose.ParseEdPublicKeyFromPEM(data)
	}
	return nil, errors.New("unsupported JWT algorithm")
}
