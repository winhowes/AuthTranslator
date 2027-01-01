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

	"github.com/winhowes/AuthTranslator/app/internal/jwks"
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

func useKeyServer(t *testing.T, url string) {
	t.Helper()
	previous := signingKeys
	signingKeys = jwks.New(url, "RS256")
	t.Cleanup(func() { signingKeys = previous })
}

func serveKeys(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	useKeyServer(t, server.URL)
}

func TestGoogleOIDCIncomingAuth(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "k1"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	useKeyServer(t, ts.URL)

	tok := makeToken("aud1", "user1", time.Now().Add(time.Hour).Unix(), key, kid)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := GoogleOIDCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"audience": "aud1"})
	if err != nil {
		t.Fatal(err)
	}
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
	useKeyServer(t, ts.URL)
	ts.Close()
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

	useKeyServer(t, ts.URL)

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
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, jwksForKey(&key.PublicKey, kid)) })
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

func TestParseAndVerifyBadHeaders(t *testing.T) {
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"a"}`))
	tok := header + "." + payload + ".sig"
	if googleAccepts(t, tok, "a") {
		t.Fatal("expected failure for bad alg")
	}

	header2 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	tok2 := header2 + "." + payload + ".sig"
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

func TestGoogleOIDCAuthenticateFailures(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "af"
	jwks := jwksForKey(&key.PublicKey, kid)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, jwks)
	}))
	defer ts.Close()

	useKeyServer(t, ts.URL)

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

	useKeyServer(t, ts.URL)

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

func TestParseAndVerifyGetKeyError(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := makeToken("a", "u", time.Now().Add(time.Hour).Unix(), key, "kid")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	defer ts.Close()
	useKeyServer(t, ts.URL)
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
	useKeyServer(t, ts.URL)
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

	useKeyServer(t, ts.URL)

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
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, jwksForKey(&key.PublicKey, "claims")) })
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

func TestGoogleOIDCInvalidHeader(t *testing.T) {
	auth := GoogleOIDCAuth{}
	if _, err := auth.ParseParams(map[string]any{"audience": "a", "header": "bad name"}); err == nil {
		t.Fatal("accepted a bad header")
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
	expires := time.Now().Add(time.Hour).Unix()
	oldKeys, newKeys := jwksForKey(&previous.PublicKey, "old"), jwksForKey(&next.PublicKey, "new")
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		if calls.Add(1) == 1 {
			fmt.Fprint(w, oldKeys)
			return
		}
		fmt.Fprint(w, newKeys)
	})
	if !googleAccepts(t, makeToken("app", "alice", expires, previous, "old"), "app") {
		t.Fatal("initial key rejected")
	}
	token := makeToken("app", "alice", expires, next, "new")
	if !googleAccepts(t, token, "app") {
		t.Fatalf("new key rejected during rotation after %d fetches", calls.Load())
	}
	if googleAccepts(t, makeToken("app", "alice", expires, previous, "old"), "app") {
		t.Fatal("retired key still accepted")
	}
	for n := range 64 {
		if _, err := signingKeys.Lookup(t.Context(), fmt.Sprintf("unknown-key-%d", n)); err == nil {
			t.Fatal("accepted an unknown key")
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("expected one load and one refresh during rotation, got %d", calls.Load())
	}
}

func TestGoogleProtectedHeaderBeforeKeyLookup(t *testing.T) {
	var calls atomic.Int32
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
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
		if googleAccepts(t, raw(header), "a") || calls.Load() != 0 {
			t.Error("looked up a key for an invalid protected header")
		}
	}
	// Control case reaches our stub key source but still cannot authenticate.
	if googleAccepts(t, raw(`{"alg":"RS256","kid":"known-format","vendor":"extra"}`), "a") || calls.Load() != 1 {
		t.Fatal("expected one attempt to load a verification key")
	}
}

func TestGoogleRetiresLastKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	serveKeys(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=300")
		if calls.Add(1) == 1 {
			fmt.Fprint(w, jwksForKey(&key.PublicKey, "old"))
			return
		}
		fmt.Fprint(w, `{"keys":[]}`)
	})
	exp := time.Now().Add(time.Hour).Unix()
	token := makeToken("app", "alice", exp, key, "old")
	if !googleAccepts(t, token, "app") {
		t.Fatal("rejected the first key")
	}
	if googleAccepts(t, makeToken("app", "alice", exp, key, "new"), "app") {
		t.Fatal("unknown ID succeeded")
	}
	if googleAccepts(t, token, "app") || calls.Load() != 2 {
		t.Fatal("did not honor issuer's empty key set")
	}
}
