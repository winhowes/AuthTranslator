package authplugins

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"testing"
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
