package hmacsig

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestHMACOutgoingAddAuth(t *testing.T) {
	r, err := http.NewRequest("POST", "http://service/", strings.NewReader("first"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authplugins.GetBody(r); err != nil {
		t.Fatal(err)
	}
	// A previous plugin replaced the body with another of the same length.
	r.Body.Close()
	r.Body = io.NopCloser(strings.NewReader("hello"))
	p := HMACSignature{}
	t.Setenv("SECRET", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	if fields := cfg.(*signatureParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "X-Signature" || !fields.SignsBody {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte("hello"))
	expected := hex.EncodeToString(mac.Sum(nil))
	if got := r.Header.Get("X-Signature"); got != expected {
		t.Fatalf("expected %s, got %s", expected, got)
	}
	retry, err := r.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer retry.Close()
	for _, stream := range []io.Reader{r.Body, retry} {
		data, err := io.ReadAll(stream)
		if err != nil || string(data) != "hello" {
			t.Fatalf("signature and wire body disagree: %q %v", data, err)
		}
	}
}

func TestHMACIncomingAuth(t *testing.T) {
	body := "hello"
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte(body))
	sig := hex.EncodeToString(mac.Sum(nil))
	r := &http.Request{Header: http.Header{"X-Signature": []string{sig}}, Body: io.NopCloser(strings.NewReader(body))}
	p := HMACSignatureAuth{}
	t.Setenv("SECRET", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestHMACIncomingAuthFail(t *testing.T) {
	body := "hello"
	mac := hmac.New(sha256.New, []byte("bad"))
	mac.Write([]byte(body))
	sig := hex.EncodeToString(mac.Sum(nil))
	r := &http.Request{Header: http.Header{"X-Signature": []string{sig}}, Body: io.NopCloser(strings.NewReader(body))}
	p := HMACSignatureAuth{}
	t.Setenv("SECRET", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestHMACParseParamsInvalidAlgo(t *testing.T) {
	p := HMACSignatureAuth{}
	t.Setenv("SECRET", "k")
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}, "algo": "md5"}); err == nil {
		t.Fatal("expected error for invalid algo")
	}
}

func TestHMACPluginOptionalParams(t *testing.T) {
	in := HMACSignatureAuth{}
	out := HMACSignature{}
	if got := in.OptionalParams(); len(got) != 3 || got[0] != "header" {
		t.Fatalf("unexpected optional params: %v", got)
	}
	if got := out.OptionalParams(); len(got) != 3 || got[0] != "header" {
		t.Fatalf("unexpected optional params: %v", got)
	}
}

// failPlugin is used to simulate a failing secrets provider.
type failPlugin struct{}

func (failPlugin) Prefix() string { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) {
	return "", errors.New("fail")
}

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, errors.New("err") }
func (errReadCloser) Close() error             { return nil }

func TestHMACRequiredParams(t *testing.T) {
	in := HMACSignatureAuth{}
	out := HMACSignature{}
	if got := in.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params: %v", got)
	}
	if got := out.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params: %v", got)
	}
}

func TestHMACParseParamsDefaults(t *testing.T) {
	in := HMACSignatureAuth{}
	out := HMACSignature{}
	t.Setenv("SECRET", "k")
	icfg, err := in.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	ocfg, err := out.ParseParams(map[string]interface{}{"secrets": []string{"env:SECRET"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg := icfg.(*signatureParams); cfg.Header != "X-Signature" || cfg.Algo != "sha256" || cfg.Prefix != "" {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
	if cfg := ocfg.(*signatureParams); cfg.Header != "X-Signature" || cfg.Algo != "sha256" || cfg.Prefix != "" {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
}

func TestHashFuncVariants(t *testing.T) {
	algos := map[string]int{"sha1": 20, "sha256": 32, "sha512": 64, "": 32}
	for algo, size := range algos {
		f, err := hashFunc(algo)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", algo, err)
		}
		h := f()
		h.Write([]byte("abc"))
		if n := len(h.Sum(nil)); n != size {
			t.Fatalf("unexpected size for %s: %d", algo, n)
		}

	}
	if _, err := hashFunc("bad"); err == nil {
		t.Fatal("expected error for bad algo")
	}

}

func TestHMACOutgoingEdgeCases(t *testing.T) {
	secrets.Register(failPlugin{})
	t.Setenv("SECRET", "key")
	p := HMACSignature{}
	// invalid params type
	r := &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected no header, got %s", h)
	}

	// missing secrets
	r = &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	if err := p.AddAuth(context.Background(), r, &signatureParams{}); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected no header, got %s", h)
	}

	// secret loading error
	r = &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	cfg := &signatureParams{Secrets: []string{"fail:oops"}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected no header, got %s", h)
	}

	// body read error
	r = &http.Request{Header: http.Header{}, Body: errReadCloser{}}
	cfg = &signatureParams{Secrets: []string{"env:SECRET"}}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected no header, got %s", h)
	}

	// unsupported algo
	r = &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	cfg = &signatureParams{Secrets: []string{"env:SECRET"}, Algo: "bad"}
	if err := p.AddAuth(context.Background(), r, cfg); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("X-Signature"); h != "" {
		t.Fatalf("expected no header, got %s", h)
	}

	// successful custom header/prefix
	r = &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	cfg = &signatureParams{Secrets: []string{"env:SECRET"}, Header: "Sig", Prefix: "pre:", Algo: "sha512"}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New, []byte("key"))
	mac.Write([]byte("body"))
	expected := "pre:" + hex.EncodeToString(mac.Sum(nil))
	if h := r.Header.Get("Sig"); h != expected {
		t.Fatalf("expected %s, got %s", expected, h)
	}
}

func TestHMACIncomingEdgeCases(t *testing.T) {
	secrets.Register(failPlugin{})
	t.Setenv("SECRET", "key")
	p := HMACSignatureAuth{}
	// invalid params type
	r := &http.Request{Header: http.Header{"X-Signature": []string{"sig"}}, Body: io.NopCloser(strings.NewReader("body"))}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected false for invalid params")
	}

	// body read error
	r = &http.Request{Header: http.Header{"X-Signature": []string{strings.Repeat("a", 64)}}, Body: errReadCloser{}}
	cfg := &signatureParams{Secrets: []string{"env:SECRET"}, Header: "X-Signature"}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected false for body read error")
	}

	// missing header
	r = &http.Request{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("body"))}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected false for missing header")
	}

	// unsupported algo
	r = &http.Request{Header: http.Header{"X-Signature": []string{"sig"}}, Body: io.NopCloser(strings.NewReader("body"))}
	cfg = &signatureParams{Secrets: []string{"env:SECRET"}, Algo: "bad"}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected false for bad algo")
	}

	// secret error then success
	body := "hello"
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte(body))
	sig := hex.EncodeToString(mac.Sum(nil))
	r = &http.Request{Header: http.Header{"X-Signature": []string{sig}}, Body: io.NopCloser(strings.NewReader(body))}
	cfg = &signatureParams{Secrets: []string{"fail:oops", "env:SECRET"}, Header: "X-Signature", Algo: "sha256"}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
}

func TestHMACParseParamsMissingSecrets(t *testing.T) {
	in := HMACSignatureAuth{}
	out := HMACSignature{}
	if _, err := in.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
	if _, err := out.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}

func TestHMACParseParamsUnknownField(t *testing.T) {
	in := HMACSignatureAuth{}
	if _, err := in.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error")
	}
	out := HMACSignature{}
	if _, err := out.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error")
	}
}

func TestHMACNames(t *testing.T) {
	in := HMACSignatureAuth{}
	out := HMACSignature{}
	if in.Name() != "hmac_signature" || out.Name() != "hmac_signature" {
		t.Fatalf("unexpected names %s %s", in.Name(), out.Name())
	}
}

func TestHMACParseParamsTypeMismatch(t *testing.T) {
	out := HMACSignature{}
	if _, err := out.ParseParams(map[string]interface{}{"secrets": "bad"}); err == nil {
		t.Fatal("expected error")
	}
}
func TestHMACStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"X-Signature": []string{"sig"}}}
	h := HMACSignatureAuth{}
	h.StripAuth(r, nil)
	if r.Header.Get("X-Signature") == "" {
		t.Fatal("header should remain when params nil")
	}
	h.StripAuth(r, struct{}{})
	if r.Header.Get("X-Signature") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestHMACOutgoingParseParamsBadAlgo(t *testing.T) {
	p := HMACSignature{}
	t.Setenv("S", "k")
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "algo": "bad"}); err == nil {
		t.Fatal("expected error for unsupported algo")
	}
}

func TestSignatureHeaderValidation(t *testing.T) {
	p := HMACSignatureAuth{}
	for field, value := range map[string]string{"header": "Bad Header", "prefix": "a\nb"} {
		if _, err := p.ParseParams(map[string]any{"secrets": []string{"env:HOOK_KEY"}, field: value}); err == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
	t.Setenv("HOOK_KEY", "sample")
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:HOOK_KEY"}, "header": "X-Custom", "prefix": "mac="})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("sample"))
	io.WriteString(mac, "payload")
	sig := "mac=" + hex.EncodeToString(mac.Sum(nil))
	r := &http.Request{Header: http.Header{"X-Custom": []string{sig, sig}}, Body: io.NopCloser(strings.NewReader("payload"))}
	if p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted duplicate signature")
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || string(body) != "payload" {
		t.Fatal("consumed body")
	}
}

func TestHMACKnownAlgorithmsRoundTrip(t *testing.T) {
	t.Setenv("ROTATING_KEY", "test-key")
	incoming, outgoing := HMACSignatureAuth{}, HMACSignature{}
	for _, algo := range []string{"sha1", "sha256", "sha512"} {
		settings := map[string]any{"secrets": []string{"env:ROTATING_KEY"}, "algo": algo, "prefix": algo + "="}
		ic, err := incoming.ParseParams(settings)
		if err != nil {
			t.Fatal(err)
		}
		oc, err := outgoing.ParseParams(settings)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: make(http.Header), Body: io.NopCloser(strings.NewReader("body"))}
		if err := outgoing.AddAuth(t.Context(), r, oc); err != nil {
			t.Fatal(err)
		}
		if !incoming.Authenticate(t.Context(), r, ic) {
			t.Fatalf("could not verify %s", algo)
		}
		changed := &http.Request{Header: r.Header, Body: io.NopCloser(strings.NewReader("different"))}
		if incoming.Authenticate(t.Context(), changed, ic) {
			t.Fatalf("changed body accepted for %s", algo)
		}
	}
}
