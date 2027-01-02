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
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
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
	prepared, err := s.Prepare(ctx)
	if err != nil {
		return "", err
	}
	return prepared.Sign(subject)
}

// PreparedSigner pins one validated credential to an OAuth cache lookup
// and any subsequent assertion. It never caches a signed assertion.
type PreparedSigner struct {
	signer   *Signer
	key      any
	material string
}

func (s *Signer) Prepare(ctx context.Context) (PreparedSigner, error) {
	if err := ctx.Err(); err != nil {
		return PreparedSigner{}, err
	}
	return secrets.PrepareSecret(ctx, s.refs, func(material string) (PreparedSigner, error) {
		key, err := s.keys.get(s.method.Alg(), material, true, len(s.refs))
		return PreparedSigner{signer: s, key: key, material: material}, err
	})
}

// CacheIdentity includes the actual key, protected header and all static
// claims, excluding only the per-assertion timestamps and random token ID.
func (p PreparedSigner) CacheIdentity() string {
	s := p.signer
	if s == nil {
		return ""
	}
	return string(tokenbox.Digest("OAuth signer", s.prefix, s.tail, s.subject, s.ttl.String(), p.material))
}

func (p PreparedSigner) Sign(subject string) (string, error) {
	s, key := p.signer, p.key
	if s == nil {
		return "", errors.New("missing JWT signer")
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
