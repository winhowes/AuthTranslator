package googleoidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestGoogleOIDCAddAuth(t *testing.T) {
	raw := metadataToken(time.Now().Add(time.Hour))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("missing metadata header")
		}
		if q := r.URL.Query().Get("audience"); q != "testaud" {
			t.Errorf("unexpected audience %s", q)
		}
		fmt.Fprint(w, raw)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := GoogleOIDC{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "testaud"})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*googleOIDCParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}

	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+raw {
		t.Fatal("metadata token did not reach the upstream header")
	}
}

func TestGoogleOIDCDefaults(t *testing.T) {
	raw := metadataToken(time.Now().Add(time.Hour))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, raw)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := GoogleOIDC{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "aud"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+raw {
		t.Fatalf("unexpected header %s", got)
	}
}

func TestGoogleOIDCAddAuthFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	oldHost := MetadataHost
	MetadataHost = ts.URL
	defer func() { MetadataHost = oldHost }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	p := GoogleOIDC{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "failaud"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if got := r.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected empty header, got %s", got)
	}
}

type failTransport struct{ called bool }

func (ft *failTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ft.called = true
	return nil, fmt.Errorf("called")
}

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, fmt.Errorf("err") }
func (errReadCloser) Close() error             { return nil }

func metadataToken(exp time.Time) string {
	raw := fmt.Sprintf(`{"exp":%d}`, exp.Unix())
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(raw)) + ".signature"
}

func TestGoogleOIDCAddAuthCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		previous := HTTPClient
		defer func() { HTTPClient = previous }()
		var calls int
		HTTPClient = &http.Client{Transport: metadataRoundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(metadataToken(time.Now().Add(time.Minute))))}, nil
		})}
		p := GoogleOIDC{}
		cfg, err := p.ParseParams(map[string]any{"audience": "aud", "header": "X-ID", "prefix": ""})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{}}
		get := func(want int) {
			t.Helper()
			if err := p.AddAuth(t.Context(), r, cfg); err != nil || calls != want || !strings.HasPrefix(r.Header.Get("X-ID"), "eyJ") {
				t.Fatalf("got %d calls, expected %d (%v)", calls, want, err)
			}
		}
		get(1)
		get(1)
		p.Invalidate(r, cfg)
		get(2)
		time.Sleep(time.Minute)
		get(3)
		// Rebinding the same audience on reload releases the old cache.
		cfg, err = p.ParseParams(map[string]any{"audience": "aud", "header": "X-ID", "prefix": ""})
		if err != nil {
			t.Fatal(err)
		}
		get(4)
	})
}

func TestGoogleOIDCAddAuthExpiredCache(t *testing.T) {
	old := HTTPClient
	defer func() { HTTPClient = old }()
	p := GoogleOIDC{}
	if _, err := p.ParseParams(map[string]any{"audience": "a", "header": "bad header"}); err == nil {
		t.Fatal("bad header accepted")
	}
	cfg, err := p.ParseParams(map[string]any{"audience": "reject"})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "not-a-token", metadataToken(time.Now().Add(-time.Hour)), metadataToken(time.Now().Add(time.Hour)) + "\n"} {
		HTTPClient = &http.Client{Transport: metadataRoundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})}
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.Header.Get("Authorization") != "" {
			t.Fatal("invalid metadata token forwarded")
		}
	}
}

func TestGoogleOIDCParseParamsUnknownField(t *testing.T) {
	p := GoogleOIDC{}
	if _, err := p.ParseParams(map[string]interface{}{"audience": "a", "bad": true}); err == nil {
		t.Fatal("expected error")
	}
	a := GoogleOIDCAuth{}
	if _, err := a.ParseParams(map[string]interface{}{"audience": "a", "extra": 1}); err == nil {
		t.Fatal("expected error")
	}
}

func makeToken(aud, sub string, exp int64, key *rsa.PrivateKey, kid string) string {
	return makeTokenOptionalExp(aud, sub, &exp, key, kid)
}

func makeTokenOptionalExp(aud, sub string, exp *int64, key *rsa.PrivateKey, kid string) string {
	claims := map[string]any{"iss": "https://accounts.google.com", "aud": aud, "sub": sub}
	if exp != nil {
		claims["exp"] = *exp
	}
	return signIDToken(claims, key, kid)
}

func signIDToken(claims map[string]any, key *rsa.PrivateKey, kid string) string {
	headerBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
	header := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadBytes, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := header + "." + payload
	h := sha256.Sum256([]byte(signingInput))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func jwksForKey(pub *rsa.PublicKey, kid string) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBytes := make([]byte, 0)
	e := pub.E
	for e > 0 {
		eBytes = append([]byte{byte(e % 256)}, eBytes...)
		e /= 256
	}
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)
	return fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"%s","alg":"RS256","n":"%s","e":"%s"}]}`, kid, n, eStr)
}

func TestGoogleOIDCIncomingAuth(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "k1"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	tok := makeToken("aud1", "user1", time.Now().Add(time.Hour).Unix(), key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := GoogleOIDCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "aud1"})
	if err != nil {
		t.Fatal(err)
	}
	keyCache.mu.Lock()
	oldKeys, oldExpiry := keyCache.keys, keyCache.expiry
	keyCache.keys = nil
	keyCache.mu.Unlock()
	t.Cleanup(func() {
		keyCache.mu.Lock()
		keyCache.keys, keyCache.expiry = oldKeys, oldExpiry
		keyCache.mu.Unlock()
	})
	if _, ok := p.Identify(r, cfg); ok {
		t.Fatal("identity before authentication")
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	bound := signIDToken(map[string]any{
		"iss": "https://accounts.google.com", "aud": "aud1", "sub": "user1", "exp": time.Now().Add(time.Hour).Unix(),
		"cnf": map[string]any{"jkt": "key"},
	}, key, kid)
	if p.Authenticate(t.Context(), &http.Request{Header: http.Header{"Authorization": {"Bearer " + bound}}}, cfg) {
		t.Fatal("accepted a sender-constrained ID token as a bearer credential")
	}
	browser, err := p.ParseParams(map[string]any{"audience": "aud1", "websocket_cookie": "login", "websocket_origins": []string{"https://app.example"}})
	if err != nil {
		t.Fatal(err)
	}
	open := &http.Request{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{
		"Upgrade": {"websocket"}, "Origin": {"https://app.example"}, "Cookie": {"login=" + tok},
	}}
	if !p.Authenticate(t.Context(), open, browser) {
		t.Fatal("rejected browser ID token")
	}
	if id, ok := p.Identify(open, browser); !ok || id != "user1" {
		t.Fatal("missing verified identity")
	}
	p.StripAuth(open, browser)
	if open.Header.Get("Cookie") != "" {
		t.Fatal("ID token leaked")
	}

	// Simulate signing key rotation between authentication and identification.
	keyCache.mu.Lock()
	keyCache.keys = map[string]*rsa.PublicKey{}
	keyCache.mu.Unlock()
	if id, ok := p.Identify(r, cfg); !ok || id != "user1" {
		t.Fatalf("unexpected identifier %s", id)
	}
	r.Header.Add("Authorization", "Bearer ambiguous")
	if p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted ambiguous credentials")
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	if _, ok := p.Identify(r, cfg); ok {
		t.Fatal("reused stale identity after failed authentication")
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestGoogleOIDCIncomingAuthFail(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "k2"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	tok := makeToken("aud2", "u", time.Now().Add(-time.Hour).Unix(), key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := GoogleOIDCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "aud1"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}
func TestVerifyRS256AndParseAndVerify(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "kid1"
	tok := makeToken("aud", "sub", time.Now().Add(time.Hour).Unix(), key, kid)
	parts := strings.Split(tok, ".")
	keyCache.mu.Lock()
	oldKeys, oldExpiry := keyCache.keys, keyCache.expiry
	t.Cleanup(func() {
		keyCache.mu.Lock()
		keyCache.keys, keyCache.expiry = oldKeys, oldExpiry
		keyCache.mu.Unlock()
	})
	keyCache.keys = map[string]*rsa.PublicKey{kid: &key.PublicKey}
	keyCache.expiry = time.Now().Add(time.Hour)
	keyCache.mu.Unlock()
	if !googleAccepts(t, tok, "aud") {
		t.Fatal("rejected a correctly signed token")
	}
	if googleAccepts(t, tok+"bad", "aud") {
		t.Fatal("accepted a modified signature")
	}
	if googleAccepts(t, parts[0]+"."+parts[1]+".bad", "a") {
		t.Fatal("expected parseAndVerify failure")
	}
}

func TestFetchKeysCacheControl(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "kc"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = nil
		keyCache.mu.Unlock()
	}()

	if _, err := getKey(t.Context(), kid); err != nil {
		t.Fatal(err)
	}
	keyCache.mu.RLock()
	_, ok := keyCache.keys[kid]
	exp := keyCache.expiry
	keyCache.mu.RUnlock()
	if !ok {
		t.Fatalf("expected key %s to be cached", kid)
	}
	if exp.Before(time.Now().Add(55*time.Second)) || exp.After(time.Now().Add(65*time.Second)) {
		t.Fatalf("unexpected expiry %v", exp)
	}
}

func TestFetchKeysCacheControlInvalid(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "kbad"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=nope")
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = nil
		keyCache.mu.Unlock()
	}()

	if key, err := getKey(t.Context(), kid); err != nil || key == nil {
		t.Fatalf("could not use response for the current request: %v", err)
	}
	keyCache.mu.RLock()
	defer keyCache.mu.RUnlock()
	if len(keyCache.keys) != 0 || keyCache.expiry.After(time.Now()) {
		t.Error("a malformed freshness directive allowed cached reuse")
	}
}

func TestParseAndVerifyBadHeaders(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: &failTransport{}}
	t.Cleanup(func() { HTTPClient = oldClient })
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"a"}`))
	tok := header + "." + payload + ".sig"
	if googleAccepts(t, tok, "a") {
		t.Fatal("expected failure for bad alg")
	}

	header2 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	tok2 := header2 + "." + payload + ".sig"
	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = map[string]*rsa.PublicKey{"k": nil}
	keyCache.expiry = time.Now().Add(time.Hour)
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()
	if googleAccepts(t, tok2, "a") {
		t.Fatal("expected failure for missing kid")
	}

	header3 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"missing"}`))
	tok3 := header3 + "." + payload + ".sig"
	if googleAccepts(t, tok3, "a") {
		t.Fatal("expected failure for unknown kid")
	}
}

func TestGoogleOIDCParseParamsCustomAndMissing(t *testing.T) {
	p := GoogleOIDC{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"audience": "a",
		"header":   "H",
		"prefix":   "Pre ",
	})
	if err != nil {
		t.Fatal(err)
	}
	pcfg := cfg.(*googleOIDCParams)
	if pcfg.Header != "H" || pcfg.Prefix != "Pre " || pcfg.Audience != "a" {
		t.Fatalf("unexpected config %#v", pcfg)
	}
	if _, err := p.ParseParams(map[string]interface{}{"header": "H"}); err == nil {
		t.Fatal("expected error for missing audience")
	}
}

func TestGoogleOIDCAuthParseParamsCustomAndMissing(t *testing.T) {
	if _, err := (&GoogleOIDCAuth{}).ParseParams(map[string]any{"audience": "aud", "websocket_cookie": "sid"}); err == nil {
		t.Fatal("accepted missing origins")
	}
	g := GoogleOIDCAuth{}
	cfg, err := g.ParseParams(map[string]interface{}{
		"audience": "a",
		"header":   "X",
		"prefix":   "P ",
	})
	if err != nil {
		t.Fatal(err)
	}
	icfg := cfg.(*inParams)
	if icfg.Header != "X" || icfg.Prefix != "P " || icfg.Audience != "a" {
		t.Fatalf("unexpected config %#v", icfg)
	}
	if _, err := g.ParseParams(map[string]interface{}{"header": "X"}); err == nil {
		t.Fatal("expected error for missing audience")
	}
}

func TestFetchKeysExpiresHeader2(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "exp1"
	jwks := jwksForKey(&key.PublicKey, kid)
	exp := time.Now().Add(90 * time.Minute).Round(time.Second).UTC()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Expires", exp.Format(http.TimeFormat))
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()

	if _, err := getKey(t.Context(), kid); err != nil {
		t.Fatal(err)
	}
	keyCache.mu.RLock()
	_, ok := keyCache.keys[kid]
	gotExp := keyCache.expiry
	keyCache.mu.RUnlock()
	if !ok {
		t.Fatal("key not cached")
	}
	if gotExp.Before(exp.Add(-time.Second)) || gotExp.After(exp.Add(time.Second)) {
		t.Fatalf("unexpected expiry %v", gotExp)
	}
}

func TestGetKeyTriggersFetch(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "fetch"
	jwks := jwksForKey(&key.PublicKey, kid)
	called := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = map[string]*rsa.PublicKey{"old": nil}
	keyCache.expiry = time.Now().Add(-time.Minute)
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()

	k, err := getKey(t.Context(), kid)
	if err != nil || !called || k == nil {
		t.Fatalf("fetch did not occur or error %v", err)
	}
}

func TestGoogleOIDCAuthenticateFailures(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "af"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()

	tok := makeToken("good", "sub", time.Now().Add(time.Hour).Unix(), key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bad " + tok}}}
	auth := GoogleOIDCAuth{}
	cfg, _ := auth.ParseParams(map[string]interface{}{"audience": "good", "prefix": "Bearer "})
	if auth.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected prefix mismatch failure")
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	cfg2, _ := auth.ParseParams(map[string]interface{}{"audience": "other"})
	if auth.Authenticate(context.Background(), r, cfg2) {
		t.Fatal("expected audience mismatch failure")
	}
}

func TestGoogleOIDCIdentifyNoSub(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "nosub"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()

	headerBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
	header := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadBytes, _ := json.Marshal(map[string]interface{}{"iss": "https://accounts.google.com", "aud": "a", "exp": time.Now().Add(time.Hour).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signInput := header + "." + payload
	h := sha256.Sum256([]byte(signInput))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	tok := signInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	auth := GoogleOIDCAuth{}
	cfg, _ := auth.ParseParams(map[string]interface{}{"audience": "a"})
	if id, ok := auth.Identify(r, cfg); ok || id != "" || auth.Authenticate(t.Context(), r, cfg) {
		t.Fatal("expected identify failure")
	}
}

func TestGoogleOIDCParamMethods(t *testing.T) {
	p := GoogleOIDC{}
	if got := p.RequiredParams(); len(got) != 1 || got[0] != "audience" {
		t.Fatalf("unexpected required params %v", got)
	}
	if got := p.OptionalParams(); len(got) != 2 || got[0] != "header" || got[1] != "prefix" {
		t.Fatalf("unexpected optional params %v", got)
	}
	a := GoogleOIDCAuth{}
	if got := a.RequiredParams(); len(got) != 1 || got[0] != "audience" {
		t.Fatalf("unexpected required params %v", got)
	}
	if got := a.OptionalParams(); !slices.Equal(got, []string{"header", "prefix", "websocket_cookie", "websocket_origins"}) {
		t.Fatalf("unexpected optional params %v", got)
	}
}

func TestFetchTokenError(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: &failTransport{}}
	defer func() { HTTPClient = oldClient }()
	oldHost := MetadataHost
	defer func() { MetadataHost = oldHost }()
	MetadataHost = "http://example.com"
	if _, _, err := fetchToken(t.Context(), "aud"); err == nil {
		t.Fatal("expected error")
	}
}

func TestVerifyRS256DecodeError(t *testing.T) {
	if googleAccepts(t, "eyJhbGciOiJSUzI1NiJ9.e30.!!", "aud") {
		t.Fatal("expected failure")
	}
}

func TestGoogleOIDCAddAuthWrongConfigType(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := GoogleOIDC{}
	if err := p.AddAuth(context.Background(), r, 5); err == nil {
		t.Fatal("expected error")
	}
	if val := r.Header.Get("Authorization"); val != "" {
		t.Fatalf("expected no header set, got %s", val)
	}
}

func TestGetKeyFetchError(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: &failTransport{}}
	defer func() { HTTPClient = oldClient }()
	oldURL := CertsURL
	CertsURL = "http://example.com"
	defer func() { CertsURL = oldURL }()
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	if _, err := getKey(t.Context(), "missing"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseTokenBranches(t *testing.T) {
	if googleAccepts(t, "a.b", "a") {
		t.Fatal("expected parts error")
	}
	badH := base64.RawURLEncoding.EncodeToString([]byte("{"))
	if googleAccepts(t, badH+".b.c", "a") {
		t.Fatal("expected header unmarshal fail")
	}
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	if googleAccepts(t, h+".??.sig", "a") {
		t.Fatal("expected payload decode fail")
	}
	badP := base64.RawURLEncoding.EncodeToString([]byte("{"))
	if googleAccepts(t, h+"."+badP+".sig", "a") {
		t.Fatal("expected payload unmarshal fail")
	}
}

func TestFetchKeysInvalidJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "notjson")
	}))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	if _, _, err := fetchKeys(t.Context()); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseAndVerifyGetKeyError(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := makeToken("a", "u", time.Now().Add(time.Hour).Unix(), key, "kid")
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Now().Add(-time.Hour)
	keyCache.mu.Unlock()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	if googleAccepts(t, tok, "a") {
		t.Fatal("expected failure")
	}
}

func TestGoogleOIDCAuthenticateInvalidParams(t *testing.T) {
	r := &http.Request{}
	g := GoogleOIDCAuth{}
	if g.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected failure")
	}
}

func TestGoogleOIDCIdentifyWrongParams(t *testing.T) {
	r := &http.Request{}
	g := GoogleOIDCAuth{}
	if id, ok := g.Identify(r, 5); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestGoogleOIDCIdentifyPrefixMismatch(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"Token abc"}}}
	g := GoogleOIDCAuth{}
	cfg, _ := g.ParseParams(map[string]interface{}{"audience": "a"})
	if id, ok := g.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected prefix mismatch failure")
	}
}

func TestParseExpiryValues(t *testing.T) {
	if d := parseExpiry("bad"); !d.IsZero() {
		t.Fatalf("unexpected expiry %v", d)
	}
	part := base64.RawURLEncoding.EncodeToString([]byte("{"))
	if d := parseExpiry("h." + part); !d.IsZero() {
		t.Fatalf("unexpected expiry %v", d)
	}
	for _, bad := range []string{`{"EXP":123}`, `{"exp":12,"\u0065xp":123}`} {
		payload := base64.RawURLEncoding.EncodeToString([]byte(bad))
		if !parseExpiry("h." + payload + ".sig").IsZero() {
			t.Fatal("accepted an ambiguous expiry")
		}
	}
	expTime := time.Now().Add(time.Hour).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d,"EXP":2}`, expTime)))
	d := parseExpiry("h." + payload + ".sig")
	if d.Unix() != expTime {
		t.Fatalf("unexpected expiry %v", d)
	}
}

func TestParseAndVerifyBadToken(t *testing.T) {
	if googleAccepts(t, "abc", "a") {
		t.Fatal("expected failure for malformed token")
	}
}

func TestFetchTokenBadURL(t *testing.T) {
	oldHost := MetadataHost
	MetadataHost = "://"
	defer func() { MetadataHost = oldHost }()
	if _, _, err := fetchToken(t.Context(), "aud"); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchKeysInvalidKeyData(t *testing.T) {
	jwks := `{"keys":[{"kty":"RSA","kid":"bad","alg":"RS256","n":"!!","e":"!!"}]}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, jwks) }))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	if _, _, err := fetchKeys(t.Context()); err == nil {
		t.Fatal("accepted an unusable key set")
	}
	keyCache.mu.RLock()
	_, ok := keyCache.keys["bad"]
	keyCache.mu.RUnlock()
	if ok {
		t.Fatal("invalid key should not be cached")
	}
}
func TestGoogleOIDCStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"tok"}}}
	g := GoogleOIDCAuth{}
	g.StripAuth(r, nil)
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params nil")
	}
	g.StripAuth(r, struct{}{})
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestGoogleOIDCIdentifyParseFail(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer bad"}}}
	g := GoogleOIDCAuth{}
	cfg, _ := g.ParseParams(map[string]interface{}{"audience": "a"})
	if id, ok := g.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected failure, got %s", id)
	}
}

func TestGoogleOIDCAuthenticateExpired(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "ex"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, jwks) }))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()
	tok := makeToken("aud", "u", time.Now().Add(-time.Hour).Unix(), key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	g := GoogleOIDCAuth{}
	cfg, _ := g.ParseParams(map[string]interface{}{"audience": "aud"})
	if g.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure for expired token")
	}
}

type bodyErrTransport struct{}

func (bodyErrTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(errReadCloser{})}, nil
}

func TestFetchTokenReadError(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: bodyErrTransport{}}
	defer func() { HTTPClient = oldClient }()
	oldHost := MetadataHost
	defer func() { MetadataHost = oldHost }()
	MetadataHost = "http://example.com"
	if _, _, err := fetchToken(t.Context(), "aud"); err == nil {
		t.Fatal("expected read error")
	}
}

func TestFetchKeysBadExponent(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	jwks := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"bad","alg":"RS256","n":"%s","e":"!!"}]}`, n)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, jwks) }))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	if _, _, err := fetchKeys(t.Context()); err == nil {
		t.Fatal("accepted an unusable key set")
	}
	keyCache.mu.RLock()
	_, ok := keyCache.keys["bad"]
	keyCache.mu.RUnlock()
	if ok {
		t.Fatal("bad key should not be cached")
	}
}

type fetchErrTransport struct{}

func (fetchErrTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: errReadCloser{}}, nil
}

func TestFetchKeysBodyError(t *testing.T) {
	oldClient := HTTPClient
	HTTPClient = &http.Client{Transport: fetchErrTransport{}}
	defer func() { HTTPClient = oldClient }()
	oldURL := CertsURL
	CertsURL = "http://example.com"
	defer func() { CertsURL = oldURL }()
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	if _, _, err := fetchKeys(t.Context()); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchKeysExpiresHeader(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(2 * time.Hour).UTC().Format(http.TimeFormat)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Expires", exp)
		fmt.Fprint(w, jwksForKey(&key.PublicKey, "exp"))
	}))
	defer ts.Close()
	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()
	keyCache.mu.Lock()
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	if _, err := getKey(t.Context(), "exp"); err != nil {
		t.Fatal(err)
	}
	keyCache.mu.RLock()
	expTime := keyCache.expiry
	keyCache.mu.RUnlock()
	if expTime.Before(time.Now().Add(119*time.Minute)) || expTime.After(time.Now().Add(121*time.Minute)) {
		t.Fatalf("unexpected expiry %v", expTime)
	}
}
func TestGoogleOIDCAuthenticateParseFail(t *testing.T) {
	g := GoogleOIDCAuth{}
	cfg, _ := g.ParseParams(map[string]interface{}{"audience": "a"})
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer bad"}}}
	if g.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure for bad token")
	}
}

func TestGoogleOIDCAuthenticateNoExp(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "noexp"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, jwks) }))
	defer ts.Close()

	oldURL := CertsURL
	CertsURL = ts.URL
	defer func() { CertsURL = oldURL }()
	oldClient := HTTPClient
	HTTPClient = ts.Client()
	defer func() { HTTPClient = oldClient }()

	keyCache.mu.Lock()
	oldKeys := keyCache.keys
	oldExp := keyCache.expiry
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.mu.Unlock()
	defer func() {
		keyCache.mu.Lock()
		keyCache.keys = oldKeys
		keyCache.expiry = oldExp
		keyCache.mu.Unlock()
	}()

	tok := makeTokenOptionalExp("aud", "u", nil, key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	g := GoogleOIDCAuth{}
	cfg, _ := g.ParseParams(map[string]interface{}{"audience": "aud"})
	if g.Authenticate(context.Background(), r, cfg) {
		t.Fatal("accepted a missing expiry")
	}
}

func googleAccepts(t *testing.T, raw, audience string) bool {
	t.Helper()
	p := GoogleOIDCAuth{}
	cfg, err := p.ParseParams(map[string]any{"audience": audience})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + raw}}}
	return p.Authenticate(t.Context(), r, cfg)
}

func TestGoogleOIDCClaimsAndHeaders(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyCache.mu.Lock()
	previous, expires := keyCache.keys, keyCache.expiry
	keyCache.keys = map[string]*rsa.PublicKey{"claims": &key.PublicKey}
	keyCache.expiry = time.Now().Add(time.Hour)
	keyCache.mu.Unlock()
	t.Cleanup(func() {
		keyCache.mu.Lock()
		keyCache.keys, keyCache.expiry = previous, expires
		keyCache.mu.Unlock()
	})
	for _, tc := range []struct {
		name      string
		overrides map[string]any
		valid     bool
	}{
		{"valid", nil, true},
		{"legacy issuer", map[string]any{"iss": "accounts.google.com"}, true},
		{"other issuer", map[string]any{"iss": "https://wrong.example"}, false},
		{"no issuer", map[string]any{"iss": nil}, false},
		{"missing expiry", map[string]any{"exp": nil}, false},
		{"future", map[string]any{"iat": time.Now().Add(time.Hour).Unix()}, false},
		{"out of range issue time", map[string]any{"iat": -1e80}, false},
		{"out of range activation", map[string]any{"nbf": 1e80}, false},
		{"out of range expiration", map[string]any{"exp": 1e80}, false},
		{"early", map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}, false},
		{"no subject", map[string]any{"sub": nil}, false},
		{"unpaired surrogate", map[string]any{"sub": json.RawMessage(`"a\ud800"`)}, false},
		{"valid pair", map[string]any{"sub": json.RawMessage(`"a\ud83d\ude80"`)}, true},
		{"wildcard", map[string]any{"sub": "*"}, false},
		{"space", map[string]any{"sub": " user "}, false},
		{"control", map[string]any{"sub": "u\u0000ser"}, false},
		{"number", map[string]any{"sub": 42}, false},
		{"audience list", map[string]any{"aud": []string{"x", "a"}}, true},
		{"other audience", map[string]any{"aud": []string{"x", "y"}}, false},
		{"invalid audiences", map[string]any{"aud": []any{"a", 42}}, false},
		{"invalid audience", map[string]any{"aud": 42}, false},
		{"crit", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]any{"alg": "RS256", "kid": "claims"}
			if tc.name == "crit" {
				header["crit"] = []string{"extension"}
			}
			claims := map[string]any{"aud": "a", "iss": "https://accounts.google.com", "sub": "user", "exp": time.Now().Add(time.Hour).Unix()}
			for k, v := range tc.overrides {
				if v == nil {
					delete(claims, k)
				} else {
					claims[k] = v
				}
			}
			encode := func(m map[string]any) string {
				b, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				return base64.RawURLEncoding.EncodeToString(b)
			}
			input := encode(header) + "." + encode(claims)
			digest := sha256.Sum256([]byte(input))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			raw := input + "." + base64.RawURLEncoding.EncodeToString(signature)
			if googleAccepts(t, raw, "a") != tc.valid {
				t.Fatalf("expected valid=%v", tc.valid)
			}
		})
	}
}

func TestGoogleKeyEndpointBoundaries(t *testing.T) {
	auth := GoogleOIDCAuth{}
	if _, err := auth.ParseParams(map[string]any{"audience": "a", "header": "bad name"}); err == nil {
		t.Fatal("accepted a bad header")
	}
	oldURL, oldClient := CertsURL, HTTPClient
	defer func() { CertsURL, HTTPClient = oldURL, oldClient }()
	CertsURL = "://"
	if _, _, err := fetchKeys(t.Context()); err == nil {
		t.Fatal("accepted a malformed key URL")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "issuer")
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weak := jwksForKey(&short.PublicKey, "weak")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
		case "/failure":
			w.WriteHeader(503)
			fmt.Fprint(w, jwks)
		case "/oversized":
			fmt.Fprint(w, strings.Repeat(" ", 1<<20)+jwks)
		case "/wrong-alg":
			fmt.Fprint(w, strings.ReplaceAll(jwks, "RS256", "PS256"))
		case "/weak":
			fmt.Fprint(w, weak)
		case "/duplicate":
			fmt.Fprint(w, strings.Replace(jwks, `"kid"`, `"k\u0069d":"unexpected","kid"`, 1))
		case "/wrong-case":
			fmt.Fprint(w, strings.Replace(jwks, `"keys"`, `"KEYS"`, 1))
		case "/valid":
			fmt.Fprint(w, jwks)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer ts.Close()
	HTTPClient = ts.Client()
	for _, path := range []string{"/redirect", "/failure", "/oversized", "/wrong-alg", "/weak", "/duplicate", "/wrong-case"} {
		CertsURL = ts.URL + path
		if _, _, err := fetchKeys(t.Context()); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	keyCache.mu.Lock()
	keys, expiry := keyCache.keys, keyCache.expiry
	keyCache.keys = nil
	keyCache.mu.Unlock()
	defer func() { keyCache.mu.Lock(); keyCache.keys, keyCache.expiry = keys, expiry; keyCache.mu.Unlock() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := getKey(ctx, "waiting"); err != context.Canceled {
		t.Fatalf("waiter ignored cancellation: %v", err)
	}
}

type metadataRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip metadataRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return roundTrip(r)
}

func TestGoogleMetadataBurst(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		old := HTTPClient
		defer func() { HTTPClient = old }()
		var hits atomic.Int32
		raw := makeToken("burst", "service", time.Now().Add(30*time.Second).Unix(), key, "provider")
		HTTPClient = &http.Client{Transport: metadataRoundTrip(func(r *http.Request) (*http.Response, error) {
			hits.Add(1)
			time.Sleep(25 * time.Millisecond)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})}
		p := GoogleOIDC{}
		cfg, err := p.ParseParams(map[string]any{"audience": "burst"})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				r := &http.Request{Header: http.Header{}}
				if err := p.AddAuth(t.Context(), r, cfg); err != nil || r.Header.Get("Authorization") != "Bearer "+raw {
					t.Error("missing credential", err)
				}
			})
		}
		wg.Wait()
		if n := hits.Load(); n != 1 {
			t.Fatalf("64 calls made %d provider requests", n)
		}
	})
}

func TestGoogleSigningKeyRotation(t *testing.T) {
	previous, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	payload := jwksForKey(&next.PublicKey, "new")
	googleKeyTransport(t, func(_ *http.Request) (*http.Response, error) {
		calls.Add(1)
		return signingKeysReply(payload, "public, max-age=3600"), nil
	})
	keyCache.keys = map[string]*rsa.PublicKey{"old": &previous.PublicKey}
	keyCache.expiry = time.Now().Add(time.Hour)
	expires := time.Now().Add(time.Hour).Unix()
	token := makeToken("app", "alice", expires, next, "new")
	if !googleAccepts(t, token, "app") {
		t.Fatalf("new key rejected during rotation after %d fetches", calls.Load())
	}
	if googleAccepts(t, makeToken("app", "alice", expires, previous, "old"), "app") {
		t.Fatal("retired key still accepted")
	}
	for n := range 64 {
		if _, err := getKey(t.Context(), fmt.Sprintf("unknown-key-%d", n)); err == nil {
			t.Fatal("accepted an unknown key")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one set refresh during rotation, got %d", calls.Load())
	}
}

func TestGoogleKeyFreshness(t *testing.T) {
	now := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	format := func(delta time.Duration) string { return now.Add(delta).Format(http.TimeFormat) }
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    time.Duration
	}{
		{"default", nil, time.Hour},
		{"age", http.Header{"Cache-Control": {`public, MAX-AGE = "900"`}, "Age": {"60"}}, 840 * time.Second},
		{"date", http.Header{"Cache-Control": {"max-age=120"}, "Date": {format(-time.Minute)}, "Age": {"10"}}, time.Minute},
		{"expiry", http.Header{"Expires": {format(10 * time.Minute)}, "Age": {"45"}}, 555 * time.Second},
		{"precedence", http.Header{"Cache-Control": {"max-age=80"}, "Expires": {format(time.Hour)}}, 80 * time.Second},
		{"bounded", http.Header{"Cache-Control": {"max-age=4294967295"}}, 24 * time.Hour},
		{"no cache", http.Header{"Cache-Control": {"max-age=1000", "No-Cache"}}, 0},
		{"no store", http.Header{"Cache-Control": {"NO-STORE, public"}}, 0},
		{"zero", http.Header{"Cache-Control": {"max-age=0"}}, 0},
		{"stale", http.Header{"Cache-Control": {"max-age=120"}, "Age": {"120"}}, 0},
		{"conflict", http.Header{"Cache-Control": {"max-age=15", "max-age=120"}}, 0},
		{"overflow", http.Header{"Cache-Control": {"max-age=99999999999999999"}}, 0},
		{"partial", http.Header{"Cache-Control": {"max-age=120oops"}}, 0},
		{"invalid age", http.Header{"Age": {"oops"}}, 0},
		{"repeated age", http.Header{"Age": {"1", "3"}}, 0},
		{"invalid expires", http.Header{"Expires": {"0"}}, 0},
		{"repeated expires", http.Header{"Expires": {format(time.Minute), format(time.Hour)}}, 0},
		{"past", http.Header{"Expires": {format(-time.Second)}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyExpiry(tc.headers, now, now).Sub(now); got != tc.want {
				t.Errorf("lifetime %s, want %s", got, tc.want)
			}
		})
	}
	if got := keyExpiry(http.Header{"Age": {"40"}, "Cache-Control": {"max-age=60"}}, now.Add(-2*time.Second), now); !got.Equal(now.Add(18 * time.Second)) {
		t.Error("network latency was not counted")
	}
}

func googleKeyTransport(t *testing.T, transport metadataRoundTrip) {
	t.Helper()
	oldClient, oldURL := HTTPClient, CertsURL
	HTTPClient = &http.Client{Transport: transport}
	CertsURL = "https://keys.example.test/certs"
	keyCache.mu.Lock()
	keys, expiry, miss := keyCache.keys, keyCache.expiry, keyCache.nextMiss
	keyCache.keys, keyCache.expiry, keyCache.nextMiss = nil, time.Time{}, time.Time{}
	keyCache.mu.Unlock()
	t.Cleanup(func() {
		HTTPClient, CertsURL = oldClient, oldURL
		keyCache.mu.Lock()
		keyCache.keys, keyCache.expiry, keyCache.nextMiss = keys, expiry, miss
		keyCache.mu.Unlock()
	})
}

func signingKeysReply(jwks, cc string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {cc}}, Body: io.NopCloser(strings.NewReader(jwks))}
}

func TestGoogleKeyRevalidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "known")
	record := strings.TrimSuffix(strings.TrimPrefix(jwks, `{"keys":[`), "]}")
	duplicate := `{"keys":[` + record + "," + record + `]}`
	calls := 0
	googleKeyTransport(t, func(*http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			return signingKeysReply(duplicate, "max-age=3600"), nil
		case 2, 3:
			return signingKeysReply(jwks, "max-age=3600, no-store"), nil
		case 4:
			return signingKeysReply(jwks, "max-age=60"), nil
		default:
			return nil, fmt.Errorf("provider unavailable")
		}
	})
	if _, err := getKey(t.Context(), "known"); err == nil {
		t.Fatal("ambiguous key set accepted")
	}
	for range 2 {
		if _, err := getKey(t.Context(), "known"); err != nil {
			t.Fatal(err)
		}
		if keyCache.keys != nil {
			t.Fatal("retained a no-store key set")
		}
	}
	if _, err := getKey(t.Context(), "missing"); err != errUnknownKey {
		t.Fatalf("expected missing key, got %v", err)
	}
	if _, err := refreshKey(t.Context(), "known"); err != nil {
		t.Fatal("lost completed refresh")
	}
	if _, err := getKey(t.Context(), "other"); err != errUnknownKey || calls != 4 {
		t.Fatal("refetched for an unknown key during cooldown")
	}
	keyCache.nextMiss = time.Now().Add(-time.Second)
	if _, err := getKey(t.Context(), "missing"); err == nil || calls != 5 {
		t.Fatal("miss after cooldown did not attempt refresh")
	}
	if _, err := getKey(t.Context(), "other"); err != errUnknownKey || calls != 5 {
		t.Fatal("retry storm after failed rotation refresh")
	}
	if _, err := getKey(t.Context(), "known"); err != nil || calls != 5 {
		t.Fatal("early refresh discarded a fresh known key")
	}
	keyCache.expiry = time.Now().Add(-time.Second)
	if _, err := getKey(t.Context(), "known"); err == nil || calls != 6 {
		t.Fatal("accepted a stale key after failed refresh")
	}
}

func TestGoogleConcurrentKeyRefresh(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "shared")
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		googleKeyTransport(t, func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				close(started)
				<-r.Context().Done()
				return nil, r.Context().Err()
			case 2:
				<-release
				return signingKeysReply(jwks, "max-age=900"), nil
			default:
				return nil, fmt.Errorf("redundant refresh")
			}
		})
		lookup := func(ctx context.Context, result chan<- error) {
			got, err := getKey(ctx, "shared")
			if err == nil && !key.PublicKey.Equal(got) {
				err = fmt.Errorf("wrong key")
			}
			result <- err
		}
		first, cancelFirst := context.WithCancel(t.Context())
		defer cancelFirst()
		owner := make(chan error, 1)
		go lookup(first, owner)
		<-started
		const workers = 64
		results := make(chan error, workers)
		for range workers {
			go lookup(t.Context(), results)
		}
		waiting, cancel := context.WithCancel(t.Context())
		waiter := make(chan error, 1)
		go lookup(waiting, waiter)
		synctest.Wait()
		cancel()
		if err := <-waiter; err != context.Canceled {
			t.Fatal("waiter did not cancel", err)
		}
		cancelFirst()
		if err := <-owner; err != context.Canceled {
			t.Fatal("owner did not cancel", err)
		}
		synctest.Wait()
		close(release)
		for range workers {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 2 {
			t.Fatalf("expected one canceled and one shared refresh, got %d", calls.Load())
		}
	})
}

func TestGoogleProtectedHeaderBeforeKeyLookup(t *testing.T) {
	before := HTTPClient
	transport := &failTransport{}
	HTTPClient = &http.Client{Transport: transport}
	t.Cleanup(func() { HTTPClient = before })
	keyCache.mu.Lock()
	keys, expiry, next := keyCache.keys, keyCache.expiry, keyCache.nextMiss
	keyCache.keys = nil
	keyCache.expiry = time.Time{}
	keyCache.nextMiss = time.Time{}
	keyCache.mu.Unlock()
	t.Cleanup(func() {
		keyCache.mu.Lock()
		keyCache.keys, keyCache.expiry, keyCache.nextMiss = keys, expiry, next
		keyCache.mu.Unlock()
	})

	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	claims := fmt.Sprintf(`{"aud":"a","iss":"https://accounts.google.com","sub":"user","exp":%d}`, time.Now().Add(time.Hour).Unix())
	raw := func(header string) string {
		return encode(header) + "." + encode(claims) + "." + encode("test signature")
	}
	for _, header := range []string{
		`{"alg":"RS256","kid":"first","k\u0069d":"last"}`,
		`{"alg":"RS256","kid":"claims","b64":false}`,
		`{"alg":"RS256","kid":"\udfff"}`,
	} {
		if googleAccepts(t, raw(header), "a") || transport.called {
			t.Error("looked up a key for an invalid protected header")
		}
	}
	// Control case reaches our stub key source but still cannot authenticate.
	if googleAccepts(t, raw(`{"alg":"RS256","kid":"known-format","vendor":"extra"}`), "a") || !transport.called {
		t.Fatal("expected one attempt to load a verification key")
	}
}
