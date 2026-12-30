package googleoidc

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	jose "github.com/golang-jwt/jwt/v5"
	"github.com/winhowes/AuthTranslator/app/auth"
)

// inParams configures validation of incoming Google OIDC tokens.
type inParams struct {
	Audience string `json:"audience"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
	parser   *jose.Parser
}

// CertsURL is the endpoint returning Google public signing keys. It can be overridden in tests.
var CertsURL = "https://www.googleapis.com/oauth2/v3/certs"

// keyCache stores fetched public keys and their expiration time.
var keyCache struct {
	mu     sync.RWMutex
	keys   map[string]*rsa.PublicKey
	expiry time.Time
}

// Serialize key fetches without blocking a canceled waiter.
var fetchGate = make(chan struct{}, 1)

// GoogleOIDCAuth validates Google issued ID tokens from incoming requests.
type GoogleOIDCAuth struct{}

func (g *GoogleOIDCAuth) Name() string { return "google_oidc" }

func (g *GoogleOIDCAuth) RequiredParams() []string { return []string{"audience"} }

func (g *GoogleOIDCAuth) OptionalParams() []string { return []string{"header", "prefix"} }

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
	p.parser = jose.NewParser(jose.WithValidMethods([]string{"RS256"}), jose.WithStrictDecoding(),
		jose.WithAudience(p.Audience), jose.WithExpirationRequired(), jose.WithIssuedAt())
	return p, nil
}

func fetchKeys(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, CertsURL, nil)
	if err != nil {
		return err
	}
	client := *HTTPClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Google signing key request failed (HTTP %d)", resp.StatusCode)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return fmt.Errorf("cannot read Google signing keys")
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
		return err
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
		keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	if len(keys) == 0 {
		return fmt.Errorf("no usable Google signing keys")
	}
	exp := time.Now().Add(time.Hour)
	if cc := resp.Header.Get("Cache-Control"); strings.Contains(cc, "max-age=") {
		if i := strings.Index(cc, "max-age="); i >= 0 {
			var secs int
			if _, err := fmt.Sscanf(cc[i:], "max-age=%d", &secs); err == nil {
				exp = time.Now().Add(time.Duration(secs) * time.Second)
			}
		}
	} else if e := resp.Header.Get("Expires"); e != "" {
		if t, err := http.ParseTime(e); err == nil {
			exp = t
		}
	}
	keyCache.mu.Lock()
	keyCache.keys = keys
	keyCache.expiry = exp
	keyCache.mu.Unlock()
	return nil
}

func getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	keyCache.mu.RLock()
	needFetch := keyCache.keys == nil || time.Now().After(keyCache.expiry)
	keyCache.mu.RUnlock()
	if needFetch {
		select {
		case fetchGate <- struct{}{}:
			defer func() { <-fetchGate }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// Check again in case another goroutine refreshed the cache.
		keyCache.mu.RLock()
		needFetch = keyCache.keys == nil || time.Now().After(keyCache.expiry)
		keyCache.mu.RUnlock()
		if needFetch {
			if err := fetchKeys(ctx); err != nil {
				return nil, err
			}
		}
	}
	keyCache.mu.RLock()
	key, ok := keyCache.keys[kid]
	keyCache.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("key not found")
	}
	return key, nil
}

func (g *GoogleOIDCAuth) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	authplugins.ClearVerifiedToken(r)
	cfg, ok := params.(*inParams)
	if !ok || cfg == nil || cfg.parser == nil {
		return false
	}
	token, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
	if !ok {
		return false
	}
	parsed, err := cfg.parser.Parse(token, func(t *jose.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if _, critical := t.Header["crit"]; critical || kid == "" {
			return nil, fmt.Errorf("invalid Google ID token header")
		}
		return getKey(ctx, kid)
	})
	if err != nil || !parsed.Valid {
		return false
	}
	issuer, err := parsed.Claims.GetIssuer()
	if err != nil || (issuer != "https://accounts.google.com" && issuer != "accounts.google.com") {
		return false
	}
	sub, err := parsed.Claims.GetSubject()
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
	token, ok := authplugins.Credential(r, cfg.Header, cfg.Prefix)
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
	r.Header.Del(cfg.Header)
}

func init() { authplugins.RegisterIncoming(&GoogleOIDCAuth{}) }
