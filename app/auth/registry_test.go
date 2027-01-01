package authplugins

import (
	"bytes"
	"context"
	"log/slog"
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
	for _, input := range []string{"Bearer ", "Bearer a b", "Token abc", "Bearer abc\tdef"} {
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
	r.Header.Set("X-Token", "Key xyz")
	if v, ok := Credential(r, "X-Token", "Key "); !ok || v != "xyz" {
		t.Fatal(v)
	}
	if _, ok := VerifiedToken(r.Context()); ok {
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
	if v, ok := VerifiedToken(r.Context()); !ok || v != "xyz" {
		t.Fatal("verified token missing")
	}
	saved := r.Context()
	ClearVerifiedToken(r)
	if _, ok := VerifiedToken(saved); ok {
		t.Fatal("verified token retained in request context")
	}
	if _, ok := VerifiedSubject(r, config, "xyz"); ok {
		t.Fatal("verified subject retained")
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
