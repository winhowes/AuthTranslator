package googleoidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-json-experiment/json"
	jose "github.com/golang-jwt/jwt/v5"
	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
)

// inParams configures validation of incoming Google OIDC tokens.
type inParams struct {
	authplugins.WebSocketSource
	Audience string `json:"audience"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
	verifier *authplugins.JWTVerifier
}

// CertsURL is the endpoint returning Google public signing keys. It can be overridden in tests.
var CertsURL = "https://www.googleapis.com/oauth2/v3/certs"

// keyCache stores fetched public keys and their expiration time.
var keyCache struct {
	mu       sync.RWMutex
	keys     map[string]*rsa.PublicKey
	expiry   time.Time
	nextMiss time.Time
	pending  *keyRefresh
}

// A single refresh covers every key ID, including concurrent misses.
// Only the configured JWKS endpoint can supply a key.
type keyRefresh struct {
	done     chan struct{}
	keys     map[string]*rsa.PublicKey
	err      error
	canceled bool
}

const missCooldown = 30 * time.Second

var errUnknownKey = errors.New("unknown Google signing key")

// GoogleOIDCAuth validates Google issued ID tokens from incoming requests.
type GoogleOIDCAuth struct{}

func (p *inParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}, Cookie: p.WebSocketCookie, CredentialPrefix: p.Prefix, ProvidesVerifiedToken: true}
}

func (g *GoogleOIDCAuth) Name() string { return "google_oidc" }

func (g *GoogleOIDCAuth) RequiredParams() []string { return []string{"audience"} }

func (g *GoogleOIDCAuth) OptionalParams() []string {
	return []string{"header", "prefix", "websocket_cookie", "websocket_origins"}
}

func (g *GoogleOIDCAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[inParams](m)
	if err != nil {
		return nil, err
	}
	if p.Audience == "" {
		return nil, fmt.Errorf("missing audience")
	}
	if err := authplugins.BearerHeader(&p.Header, &p.Prefix, m); err != nil {
		return nil, err
	}
	if err := p.PrepareWebSocket(m, p.Header); err != nil {
		return nil, err
	}
	p.verifier = authplugins.NewJWTVerifier("RS256", jose.WithAudience(p.Audience), jose.WithExpirationRequired())
	return p, nil
}

func fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, time.Time, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, CertsURL, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	body, headers, err := credentials.Request(HTTPClient, req)
	if err != nil {
		return nil, time.Time{}, err
	}
	var data struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, time.Time{}, errors.New("invalid Google signing key response")
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, k := range data.Keys {
		if k.Kid == "" || k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) > 4 {
			continue
		}
		e := 0
		for _, b := range eBytes {
			e = e*256 + int(b)
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 || n.BitLen() > 8192 || n.Bit(0) == 0 || e < 3 || e > 1<<31-1 || e%2 == 0 {
			continue
		}
		if keys[k.Kid] != nil {
			return nil, time.Time{}, errors.New("ambiguous Google signing key ID")
		}
		keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	if len(keys) == 0 {
		return nil, time.Time{}, fmt.Errorf("no usable Google signing keys")
	}
	return keys, keyExpiry(headers, start, time.Now()), nil
}

// Honor the provider's freshness lifetime without reusing stale keys.
// Conflicting or malformed directives cause the next request to revalidate.
func keyExpiry(h http.Header, start, now time.Time) time.Time {
	ttl := time.Hour
	hasMaxAge := false
	for _, line := range h.Values("Cache-Control") {
		for item := range strings.SplitSeq(line, ",") {
			directive, value, _ := strings.Cut(item, "=")
			switch strings.ToLower(strings.TrimSpace(directive)) {
			case "no-cache", "no-store":
				return now
			case "max-age":
				value = strings.TrimSpace(value)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = value[1 : len(value)-1]
				}
				seconds, err := strconv.ParseUint(value, 10, 32)
				if err != nil || hasMaxAge {
					return now
				}
				hasMaxAge = true
				ttl = time.Duration(seconds) * time.Second
			}
		}
	}
	date, err := http.ParseTime(h.Get("Date"))
	if err != nil {
		date = now
	}
	if !hasMaxAge {
		if expires := h.Values("Expires"); len(expires) != 0 {
			exp, err := http.ParseTime(expires[0])
			if err != nil || len(expires) != 1 {
				return now
			}
			ttl = exp.Sub(date)
		}
	}
	age := now.Sub(start)
	if values := h.Values("Age"); len(values) != 0 {
		secs, err := strconv.ParseUint(values[0], 10, 32)
		if err != nil || len(values) != 1 {
			return now
		}
		age += time.Duration(secs) * time.Second
	}
	age = max(age, now.Sub(date))
	if age >= ttl {
		return now
	}
	return now.Add(min(ttl-age, 24*time.Hour))
}

func getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	// A known key remains usable during an early refresh.
	keyCache.mu.RLock()
	key := keyCache.keys[kid]
	fresh := time.Now().Before(keyCache.expiry)
	keyCache.mu.RUnlock()
	if key != nil && fresh {
		return key, nil
	}
	return refreshKey(ctx, kid)
}

func refreshKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		keyCache.mu.Lock()
		now := time.Now()
		fresh := keyCache.keys != nil && now.Before(keyCache.expiry)
		if key := keyCache.keys[kid]; fresh && key != nil {
			keyCache.mu.Unlock()
			return key, nil
		}
		call := keyCache.pending
		if call != nil {
			keyCache.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-call.done:
				if call.canceled {
					continue
				}
				return call.lookup(kid)
			}
		}
		if fresh && now.Before(keyCache.nextMiss) {
			keyCache.mu.Unlock()
			return nil, errUnknownKey
		}
		call = &keyRefresh{done: make(chan struct{})}
		keyCache.pending = call
		keyCache.mu.Unlock()

		var expiry time.Time
		call.keys, expiry, call.err = fetchKeys(ctx)
		call.canceled = call.err != nil && ctx.Err() != nil
		keyCache.mu.Lock()
		now = time.Now()
		if call.err == nil {
			keyCache.keys, keyCache.expiry = nil, expiry
			if now.Before(expiry) {
				keyCache.keys = call.keys
			}
			keyCache.nextMiss = time.Time{}
		}
		// Limit unknown-ID refreshes across all callers, even when the
		// endpoint fails. Normal expiration always takes precedence.
		if !call.canceled && (fresh || call.keys[kid] == nil) {
			keyCache.nextMiss = now.Add(missCooldown)
		}
		keyCache.pending = nil
		close(call.done)
		keyCache.mu.Unlock()
		return call.lookup(kid)
	}
}

func (r *keyRefresh) lookup(kid string) (*rsa.PublicKey, error) {
	if r.err != nil {
		return nil, r.err
	}
	key := r.keys[kid]
	if key == nil {
		return nil, errUnknownKey
	}
	return key, nil
}

func (g *GoogleOIDCAuth) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	authplugins.ClearVerifiedToken(r)
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil || cfg.verifier == nil {
		return false
	}
	token, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	claims, err := cfg.verifier.Verify(token, func(t *jose.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("invalid Google ID token header")
		}
		return getKey(ctx, kid)
	})
	if err != nil || !authplugins.ConfirmCertificate(r, claims.MapClaims, false) {
		return false
	}
	issuer, err := claims.GetIssuer()
	if err != nil || (issuer != "https://accounts.google.com" && issuer != "accounts.google.com") {
		return false
	}
	sub, err := claims.GetSubject()
	if err != nil || !authplugins.ValidCallerID(sub) {
		return false
	}
	authplugins.SetVerifiedToken(r, cfg, token, sub)
	return true
}

// Identify reuses the verified subject, avoiding a second RSA verification
// and a potential second fetch when the provider rotates signing keys.
func (g *GoogleOIDCAuth) Identify(r *http.Request, params interface{}) (string, bool) {
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil {
		return "", false
	}
	token, ok := cfg.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return "", false
	}
	return authplugins.VerifiedSubject(r, cfg, token)
}

// StripAuth removes the Authorization header from the request.
func (g *GoogleOIDCAuth) StripAuth(r *http.Request, params interface{}) {
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&GoogleOIDCAuth{}) }
