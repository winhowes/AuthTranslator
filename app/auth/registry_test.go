package authplugins

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"

	jose "github.com/golang-jwt/jwt/v5"
)

// minimal incoming plugin
type testIncoming struct{ name string }

func (p testIncoming) Name() string                                                { return p.name }
func (testIncoming) ParseParams(map[string]interface{}) (interface{}, error)       { return nil, nil }
func (testIncoming) Authenticate(context.Context, *http.Request, interface{}) bool { return true }
func (testIncoming) RequiredParams() []string                                      { return nil }
func (testIncoming) OptionalParams() []string                                      { return nil }

// minimal outgoing plugin
type testOutgoing struct{ name string }

func (p testOutgoing) Name() string                                            { return p.name }
func (testOutgoing) ParseParams(map[string]interface{}) (interface{}, error)   { return nil, nil }
func (testOutgoing) AddAuth(context.Context, *http.Request, interface{}) error { return nil }
func (testOutgoing) RequiredParams() []string                                  { return nil }
func (testOutgoing) OptionalParams() []string                                  { return nil }

func TestRegistryIncomingOutgoing(t *testing.T) {
	// Save original registries and restore after test
	inOrig := incomingRegistry
	outOrig := outgoingRegistry
	t.Cleanup(func() {
		incomingRegistry = inOrig
		outgoingRegistry = outOrig
	})

	// reset registries
	incomingRegistry = map[string]IncomingAuthPlugin{}
	outgoingRegistry = map[string]OutgoingAuthPlugin{}

	in := testIncoming{name: "in"}
	out := testOutgoing{name: "out"}

	RegisterIncoming(in)
	RegisterOutgoing(out)

	if got := GetIncoming("in"); got == nil {
		t.Fatal("expected incoming plugin returned")
	}
	if got := GetOutgoing("out"); got == nil {
		t.Fatal("expected outgoing plugin returned")
	}
	if GetIncoming("missing") != nil {
		t.Fatal("expected nil for unknown incoming plugin")
	}
	if GetOutgoing("missing") != nil {
		t.Fatal("expected nil for unknown outgoing plugin")
	}
}

func TestLoggerAccessors(t *testing.T) {
	var buf bytes.Buffer
	testLogger := slog.New(slog.NewTextHandler(&buf, nil))
	previous := SetLogger(testLogger)
	t.Cleanup(func() { SetLogger(previous) })

	if got := Logger(); got != testLogger {
		t.Fatal("expected configured logger")
	}
	if prev := SetLogger(nil); prev != testLogger {
		t.Fatal("expected SetLogger to return previous logger")
	}
	if got := Logger(); got == nil || got == testLogger {
		t.Fatal("expected nil logger to reset to discard logger")
	}
}

func TestBearerCredentialsAndVerifiedIdentity(t *testing.T) {
	var header, prefix string
	if err := BearerHeader(&header, &prefix, nil); err != nil || header != "Authorization" || prefix != "Bearer " {
		t.Fatal(header, prefix, err)
	}
	for _, tc := range []struct{ header, prefix string }{{"a b", ""}, {"X-Key", "bad\n"}} {
		if BearerHeader(&tc.header, &tc.prefix, map[string]any{"prefix": tc.prefix}) == nil {
			t.Fatal("invalid header config accepted")
		}
	}
	r := &http.Request{Header: http.Header{}}
	if _, ok := Credential(r, header, prefix); ok {
		t.Fatal("accepted missing credentials")
	}
	for _, input := range []string{"Bearer ", "Bearer a b", "Token abc", "Bearer abc\tdef", "Bearer abc\rdef", "Bearer abc\ndef"} {
		r.Header.Set(header, input)
		if _, ok := Credential(r, header, prefix); ok {
			t.Fatalf("accepted %q", input)
		}
	}
	r.Header.Set(header, "beARer  abc")
	if v, ok := Credential(r, header, prefix); !ok || v != "abc" {
		t.Fatal(v)
	}
	r.Header.Add(header, "Bearer def")
	if _, ok := Credential(r, header, prefix); ok {
		t.Fatal("accepted duplicate credentials")
	}
	r.Header.Set("X-Token", "Key   xy z")
	if v, ok := ParseHeaderCredential(r.Header.Values("X-Token"), "Key "); !ok || v != "  xy z" {
		t.Fatal("changed custom credential whitespace")
	}
	r.Header.Set("X-Token", "Key xyz")
	if v, ok := Credential(r, "X-Token", "Key "); !ok || v != "xyz" {
		t.Fatal(v)
	}
	if _, ok := VerifiedToken(r.Context(), "alice"); ok {
		t.Fatal("unverified caller token available")
	}
	config := new(int)
	SetVerifiedToken(r, config, "xyz", "alice")
	if _, ok := VerifiedSubject(r, new(int), "xyz"); ok {
		t.Fatal("identity leaked to another plugin")
	}
	if _, ok := VerifiedSubject(r, config, "changed"); ok {
		t.Fatal("changed credential accepted")
	}
	if id, ok := VerifiedSubject(r, config, "xyz"); !ok || id != "alice" {
		t.Fatal(id)
	}
	if v, ok := VerifiedToken(r.Context(), "alice"); !ok || v != "xyz" {
		t.Fatal("verified token missing")
	}
	if _, ok := VerifiedToken(r.Context(), "other"); ok {
		t.Fatal("credential released for a different caller")
	}
	saved := r.Context()
	ClearVerifiedToken(r)
	if _, ok := VerifiedToken(saved, "alice"); ok {
		t.Fatal("verified token retained in request context")
	}
	if _, ok := VerifiedSubject(r, config, "xyz"); ok {
		t.Fatal("verified subject retained")
	}
	for _, subject := range []string{"", "*", " alice"} {
		SetVerifiedToken(r, config, "xyz", subject)
		if _, ok := VerifiedToken(r.Context(), subject); ok {
			t.Fatal("credential released for an unidentified or invalid caller")
		}
	}
}

func TestValidCallerID(t *testing.T) {
	for _, id := range []string{"reader", "service@example.org", "αβ", "internal user", "tenant:service"} {
		if !ValidCallerID(id) {
			t.Errorf("valid caller %q rejected", id)
		}
	}
	for _, id := range []string{"", "*", " * ", "\xff", "reader ", "\u00a0user", "user\x00name", "name\nsuffix", "user\tname", "\x7f"} {
		if ValidCallerID(id) {
			t.Errorf("ambiguous caller %q accepted", id)
		}
	}
}

func TestCredentialPathSegment(t *testing.T) {
	for _, s := range []string{"", ".", "..", "x/y", "x\\y", "a\nb", "\xff"} {
		if ValidPathSegment(s) {
			t.Errorf("accepted %q", s)
		}
	}
	if !ValidPathSegment("a?#%+b") {
		t.Error("invalidated escapable token")
	}
}

func TestValidOutgoingHeader(t *testing.T) {
	for _, name := range []string{"Authorization", "X-API-Key", "X-Custom-Identity", "X-Signature"} {
		if !ValidOutgoingHeader(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{
		"", "Bad Header", "origin", "HOST", "keep-alive", "Connection", "Upgrade", "TE", "Transfer-Encoding", "Trailer", "Expect",
		"content-type", "content-length", "content-encoding", "X-AT-Int", "x-at-destination", "X-Real-IP", "Forwarded",
		"x-forwarded-host", "x-tls-client-cn", "SEC-WEBSOCKET-PROTOCOL", "Proxy-Authorization",
	} {
		if ValidOutgoingHeader(name) {
			t.Errorf("accepted %q", name)
		}
	}
}

type optionalCaller struct {
	testIncoming
	id         string
	verified   bool
	identified bool
}

func (p optionalCaller) Authenticate(context.Context, *http.Request, any) bool { return p.verified }
func (p optionalCaller) Identify(*http.Request, any) (string, bool)            { return p.id, p.identified }

type requiredCaller struct{ optionalCaller }

func (p requiredCaller) AuthenticateCaller(ctx context.Context, r *http.Request, cfg any) (string, bool) {
	return p.id, p.verified && ctx == r.Context() && cfg == "config"
}

func TestAuthenticateRequest(t *testing.T) {
	r := &http.Request{}
	for _, tt := range []struct {
		name   string
		plugin IncomingAuthPlugin
		id     string
		ok     bool
	}{
		{"missing", nil, "", false},
		{"no identity", testIncoming{}, "", true},
		{"unverified", optionalCaller{id: "admin", identified: true}, "", false},
		{"optional absent", optionalCaller{verified: true, id: "ignore"}, "", true},
		{"optional present", optionalCaller{verified: true, id: "alice", identified: true}, "alice", true},
		{"optional invalid", optionalCaller{verified: true, id: "*", identified: true}, "", false},
		{"combined", requiredCaller{optionalCaller{verified: true, id: "bob"}}, "bob", true},
		{"combined absent", requiredCaller{optionalCaller{verified: true}}, "", false},
		{"combined invalid", requiredCaller{optionalCaller{verified: true, id: "*"}}, "", false},
		{"combined unverified", requiredCaller{optionalCaller{id: "admin"}}, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if id, ok := AuthenticateRequest(tt.plugin, r, "config"); id != tt.id || ok != tt.ok {
				t.Errorf("caller (%q, %t), want (%q, %t)", id, ok, tt.id, tt.ok)
			}
		})
	}
}

func TestValidIdentityURI(t *testing.T) {
	for _, s := range []string{"spiffe://trust_domain-1.example", "spiffe://example/Path_1/key-3.v2", "https://example.org:8443/id/test", "urn://example/service"} {
		if !ValidIdentityURI(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{
		"", "*", "relative/path", "https:///name", "https://me@example.org", "https://example.org/id?", "https://example.org/id#",
		"https://example.org/a/../b", "https://example.org/%2f", "https://example.org/a\\b", "https://example.org/a b",
		"spiffe://", "spiffe:///a", "spiffe://USER", "SpIfFe://user:99", "spiffe://user:99", "spiffe://user@org",
		"spiffe://ex%41mple/id", "spiffe://example/", "spiffe://example//a", "spiffe://example/a/", "spiffe://example/a/./b",
		"spiffe://example/a/..", "spiffe://example/a/%2e", "spiffe://example/a?x", "spiffe://example/a#", "spiffe://example/a:b",
		"spiffe://example/é", "spiffe://example/a\x00b", "spiffe://[::1]/a",
	} {
		if ValidIdentityURI(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestProtectedJWTHeader(t *testing.T) {
	if validJWTHeader("!", map[string]any{}) {
		t.Fatal("accepted malformed header")
	}
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{`{"alg":"RS256","kid":"🔐","KID":"vendor"}`, true},
		{`{"alg":"RS256","b64":true,"crit":["b64"]}`, true},
		{`{"alg":"RS256","b64":true}`, true},
		{`{"alg":"RS256","ext":"` + strings.Repeat("x", 2048) + `"}`, true},
		{`{"alg":"RS256","b64":false}`, false},
		{`{"alg":"RS256","b64":null}`, false},
		{`{"alg":"RS256","b64":"true"}`, false},
		{`{"alg":"RS256","b64":{}}`, false},
		{`{"alg":"RS256","crit":null}`, false},
		{`{"alg":"RS256","crit":[]}`, false},
		{`{"alg":"RS256","crit":["b64"]}`, false},
		{`{"alg":"RS256","b64":true,"crit":["b64","other"]}`, false},
		{`{"alg":"RS256","b64":true,"crit":[{}]}`, false},
		{`{"alg":"RS256","kid":"one","k\u0069d":"two"}`, false},
		{`{"alg":"RS256","ext":{"name":1,"name":1}}`, false},
		{`{"alg":"RS256","kid":"\ud800"}`, false},
	} {
		var header map[string]any
		if err := json.Unmarshal([]byte(tc.raw), &header); err != nil {
			t.Fatal(err)
		}
		input := base64.RawURLEncoding.EncodeToString([]byte(tc.raw))
		if validJWTHeader(input, header) != tc.valid {
			t.Errorf("unexpected header result: %s", tc.raw)
		}
	}
}

func TestJWTClaimsJSON(t *testing.T) {
	var claims JWTClaims
	if err := json.Unmarshal([]byte(`{"sub":"\ud83d\ude80","SUB":"other","iat":12.5}`), &claims); err != nil {
		t.Fatal(err)
	}
	if sub, err := claims.GetSubject(); err != nil || sub != "\U0001f680" || !ValidNumericDates(claims.MapClaims) {
		t.Fatal("valid claims changed")
	}
	for _, body := range []string{`{"sub":"a","s\u0075b":"b"}`, `{"sub":"a\ud800"}`, `[]`} {
		if err := json.Unmarshal([]byte(body), &JWTClaims{}); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestValidNumericDates(t *testing.T) {
	if ValidNumericDates(nil) {
		t.Error("accepted an absent claims object")
	}
	if !ValidNumericDates(map[string]any{"name": "no dates"}) {
		t.Error("optional dates became mandatory")
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		for _, value := range []any{json.Number("0"), -62135596800.0, 1.5, json.Number("253402300799.99")} {
			if !ValidNumericDates(map[string]any{name: value}) {
				t.Errorf("rejected %s=%v", name, value)
			}
		}
		for _, value := range []any{nil, "0", math.NaN(), math.Inf(1), math.Inf(-1), json.Number("1e400"), json.Number("-1e400"), 1e80, -1e80, -62135596801.0, 253402300800.0} {
			if ValidNumericDates(map[string]any{name: value}) {
				t.Errorf("accepted %s=%v", name, value)
			}
		}
	}
}

type fixedCaller string

func (f fixedCaller) FixedCallerID() string { return string(f) }

func TestFixedCallerAfterVerification(t *testing.T) {
	r := &http.Request{}
	for _, tc := range []struct {
		cfg       fixedCaller
		available bool
		want      string
		ok        bool
	}{
		{"worker", true, "worker", true},
		{"", false, "", true},
		{"*", true, "", false},
	} {
		p := testIncoming{}
		if CanIdentify(p, tc.cfg) != tc.available {
			t.Errorf("wrong caller metadata for %q", tc.cfg)
		}
		if got, ok := AuthenticateRequest(p, r, tc.cfg); got != tc.want || ok != tc.ok {
			t.Errorf("unexpected identity %q, %v", got, ok)
		}
	}
	p := optionalCaller{verified: true, id: "verified", identified: true}
	if !CanIdentify(p, fixedCaller("")) {
		t.Fatal("missed request-derived identity")
	}
	if got, ok := AuthenticateRequest(p, r, fixedCaller("configured")); !ok || got != "verified" {
		t.Fatal("overrode the verified caller")
	}
	p.verified = false
	if id, ok := AuthenticateRequest(p, r, fixedCaller("configured")); ok || id != "" {
		t.Fatal("assigned a caller to a failed authentication")
	}
}

func TestJWTVerifierReusesOnlyHeaderChecks(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	signed := func(sub, ext string, secret []byte) string {
		t.Helper()
		token := jose.NewWithClaims(jose.SigningMethodHS256, jose.MapClaims{"sub": sub})
		token.Header["trace"] = ext
		raw, err := token.SignedString(secret)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	v := NewJWTVerifier("HS256")
	lookups := 0
	selectKey := func(*jose.Token) (any, error) { lookups++; return key, nil }
	for _, sub := range []string{"first", "second"} {
		raw := signed(sub, "public", key)
		claims, err := v.Verify(raw, selectKey)
		if err != nil || claims.MapClaims["sub"] != sub {
			t.Fatal("lost caller identity", err)
		}
	}
	known := v.lastHeader.Load()
	if known == nil || strings.Contains(*known, ".") || lookups != 2 {
		t.Fatal("expected a header only and two key lookups")
	}
	for _, ext := range []string{"public", "unverified"} {
		raw := signed("third", ext, []byte(strings.Repeat("x", 32)))
		if _, err := v.Verify(raw, selectKey); err == nil || v.lastHeader.Load() != known {
			t.Fatal("invalid signature changed verification state")
		}
	}
	large := signed("fourth", strings.Repeat("y", 2048), key)
	if _, err := v.Verify(large, selectKey); err != nil || v.lastHeader.Load() != known || lookups != 5 {
		t.Fatal("oversized extension should verify without retention")
	}
	if _, err := v.Verify(signed("next", "next", key), selectKey); err != nil || v.lastHeader.Load() == known {
		t.Fatal("could not change header", err)
	}
}

func TestJWTVerifierPreflight(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	v := NewJWTVerifier("HS256")
	if _, err := v.Verify("unused", nil); err == nil {
		t.Fatal("accepted a missing key source")
	}
	for _, test := range []string{"invalid date", "unsupported encoding"} {
		claims := jose.MapClaims{"sub": "service"}
		token := jose.NewWithClaims(jose.SigningMethodHS256, claims)
		if test == "invalid date" {
			claims["iat"] = "now"
		} else {
			token.Header["b64"] = false
		}
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(raw, func(*jose.Token) (any, error) {
			t.Errorf("reached key lookup with %s", test)
			return key, nil
		}); err == nil || v.lastHeader.Load() != nil {
			t.Errorf("accepted %s", test)
		}
	}
}

func TestConcurrentJWTVerifier(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	verifier := NewJWTVerifier("HS256")
	var workers sync.WaitGroup
	for _, id := range []string{"first", "second", "next", "last"} {
		token := jose.NewWithClaims(jose.SigningMethodHS256, jose.MapClaims{"sub": id})
		token.Header["kid"] = id
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		workers.Go(func() {
			for range 40 {
				c, err := verifier.Verify(raw, func(token *jose.Token) (any, error) {
					if token.Header["kid"] != id {
						t.Error("changed key ID")
					}
					return key, nil
				})
				if err != nil || c.MapClaims["sub"] != id {
					t.Errorf("wrong subject for %s", id)
					return
				}
			}
		})
	}
	workers.Wait()
}

func TestIncomingFieldsStrip(t *testing.T) {
	r := &http.Request{Header: http.Header{
		"Authorization": {"first", "second"},
		"X-Signature":   {"third"},
		"X-Keep":        {"present"},
	}}
	fields := IncomingFields{Headers: []string{"authorization", "X-SIGNATURE", "X-Missing"}}
	fields.Strip(r)
	if len(r.Header) != 1 || r.Header.Get("X-Keep") != "present" {
		t.Fatal("stripping did not remove exactly the declared fields")
	}
}

func TestWebSocketSource(t *testing.T) {
	var disabled WebSocketSource
	if err := disabled.PrepareWebSocket(nil, "Authorization"); err != nil {
		t.Fatal(err)
	}
	if _, ok := disabled.Credential(&http.Request{Header: http.Header{"Cookie": {"sid=unexpected"}}}, "Authorization", "Bearer "); ok {
		t.Fatal("cookie enabled by default")
	}
	for _, tc := range []struct {
		name    string
		origins []string
		header  string
	}{
		{"", []string{"https://app.example"}, "H"},
		{"x y", []string{"https://app.example"}, "H"},
		{"sid", nil, "H"},
		{"sid", []string{"https://app.example"}, "cOOkie"},
		{"sid", []string{"https://app.example"}, "ORIGIN"},
	} {
		src := WebSocketSource{WebSocketCookie: tc.name, WebSocketOrigins: tc.origins}
		if src.PrepareWebSocket(map[string]any{"WebSocket_Cookie": tc.name}, tc.header) == nil {
			t.Fatalf("accepted invalid settings %+v", tc)
		}
	}
	for _, raw := range []string{"", "null", "*", "https://*.example", "https://a:b@site", "https://site:0", "https://site/path", "https://site?", "https://site#", "https://site//", "ws://site", "https://%zz", "https://app.example,https://other.example"} {
		src := WebSocketSource{WebSocketCookie: "sid", WebSocketOrigins: []string{raw}}
		if src.PrepareWebSocket(map[string]any{"websocket_origins": src.WebSocketOrigins}, "Authorization") == nil {
			t.Fatalf("accepted invalid origin %q", raw)
		}
	}
	src := WebSocketSource{WebSocketCookie: "sid", WebSocketOrigins: []string{"HTTPS://App.Example:443/", "http://localhost:80", "https://[::1]:8443"}}
	if err := src.PrepareWebSocket(map[string]any{"websocket_cookie": "sid"}, "Authorization"); err != nil {
		t.Fatal(err)
	}
	newRequest := func() *http.Request {
		return &http.Request{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{
			"Upgrade": {"WebSocket"}, "Origin": {"https://app.example"}, "Cookie": {`theme="dark"; sid="a.b=c"; affinity=one`, "a=1; SID=case-sensitive"},
		}}
	}
	for _, origin := range []string{"https://app.example", "http://localhost", "https://[::1]:8443"} {
		r := newRequest()
		r.Header.Set("Origin", origin)
		if v, ok := src.Credential(r, "Authorization", "Bearer "); !ok || v != "a.b=c" {
			t.Fatalf("missing cookie for %s", origin)
		}
		IncomingFields{Cookie: "sid"}.Strip(r)
		if got := strings.Join(r.Header.Values("Cookie"), "|"); got != `theme="dark"; affinity=one|a=1; SID=case-sensitive` {
			t.Fatalf("modified unrelated cookies: %s", got)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
	}{
		{"ordinary", func(r *http.Request) { r.Header.Del("Upgrade") }},
		{"post", func(r *http.Request) { r.Method = http.MethodPost }},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", "https://app.example") }},
		{"different scheme", func(r *http.Request) { r.Header.Set("Origin", "http://app.example") }},
		{"different port", func(r *http.Request) { r.Header.Set("Origin", "https://app.example:8443") }},
		{"suffix", func(r *http.Request) { r.Header.Set("Origin", "https://app.example.other") }},
		{"comma", func(r *http.Request) { r.Header.Set("Origin", "https://app.example,null") }},
		{"missing cookie", func(r *http.Request) { r.Header.Set("Cookie", "id=1; SID=1") }},
		{"empty cookie", func(r *http.Request) { r.Header.Set("Cookie", "sid=") }},
		{"duplicate cookie", func(r *http.Request) { r.Header.Add("Cookie", "sid=other") }},
		{"bad cookie", func(r *http.Request) { r.Header.Set("Cookie", `sid="unterminated`) }},
		{"multiple tokens", func(r *http.Request) { r.Header.Set("Cookie", "sid=a,b") }},
		{"bad credential header", func(r *http.Request) { r.Header.Set("Authorization", "Basic bad") }},
	} {
		r := newRequest()
		tc.edit(r)
		if _, ok := src.Credential(r, "Authorization", "Bearer "); ok {
			t.Errorf("accepted %s", tc.name)
		}
	}
	r := newRequest()
	r.Header.Set("Authorization", "Bearer header")
	r.Header.Del("Origin")
	r.Header.Set("Cookie", "sid=ignored")
	if v, ok := src.Credential(r, "Authorization", "Bearer "); !ok || v != "header" {
		t.Fatal("missing explicit header")
	}
	IncomingFields{Cookie: "sid", Headers: []string{"Authorization"}}.Strip(r)
	if _, ok := r.Header["Cookie"]; ok || r.Header.Get("Authorization") != "" {
		t.Fatal("left credentials")
	}
}

func TestCallerClaims(t *testing.T) {
	for _, m := range []map[string]any{
		{"caller_claim": " "}, {"scope_claim": ""}, {"scope_claim": "scp"},
		{"required_scopes": []string{"a b"}}, {"required_scopes": []string{""}},
		{"required_claims": map[string]string{"": "x"}}, {"required_claims": map[string]string{"key": ""}},
	} {
		cfg, err := ParseParams[CallerClaims](m)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.PrepareClaims(m); err == nil {
			t.Errorf("accepted %v", m)
		}
	}
	for _, bad := range []string{"", "a b", "a\n", "a\"b", "a\\b", "ü"} {
		if ValidScope(bad) {
			t.Errorf("accepted scope %q", bad)
		}
	}
	optional := &CallerClaims{}
	if err := optional.PrepareClaims(nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		claims map[string]any
		id     string
		ok     bool
	}{
		{nil, "", true},
		{map[string]any{"sub": "worker"}, "worker", true},
		{map[string]any{"sub": nil}, "", false},
		{map[string]any{"sub": "*"}, "", false},
	} {
		if id, ok := optional.CheckCaller(tc.claims); id != tc.id || ok != tc.ok {
			t.Error(id, ok)
		}
	}
	checks := CallerClaims{CallerClaim: "client_id", RequiredClaims: map[string]string{"token_use": "access"}, RequiredScopes: []string{"read", "read", "list"}}
	if err := checks.PrepareClaims(nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scopes any
		want   bool
	}{
		{"read list", true}, {"read other list ", true}, {"read read", false}, {"read\tlist", false}, {"read listing", false},
		{[]any{"list", "read", "read"}, true}, {[]any{"read", "read"}, false}, {[]any{"read list"}, false},
		{[]any{"read", "list", 42}, false}, {[]any{"read", "list", ""}, false}, {nil, false}, {42, false},
	} {
		claims := map[string]any{"sub": "user", "client_id": "service", "token_use": "access", "scope": tc.scopes}
		if id, ok := checks.CheckCaller(claims); ok != tc.want || ok && id != "service" || !ok && id != "" {
			t.Errorf("scopes %v: id %q, ok %t", tc.scopes, id, ok)
		}
	}
	checks.ScopeClaim = "scp"
	for _, tc := range []map[string]any{
		{"sub": "user", "token_use": "access", "scp": "list read"},
		{"client_id": "service", "token_use": "id", "scp": "list read"},
		{"client_id": "service", "token_use": []any{"access"}, "scp": "list read"},
		{"client_id": "service", "token_use": "access", "scope": "list read"},
		{"client_id": "service", "token_use": "access", "scope": "list", "scp": "read"},
	} {
		if id, ok := checks.CheckCaller(tc); ok || id != "" {
			t.Errorf("accepted %v", tc)
		}
	}
}
