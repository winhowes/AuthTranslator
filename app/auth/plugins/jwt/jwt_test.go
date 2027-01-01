package jwt

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func makeHS256Token(aud, sub, key string, exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	payloadMap := map[string]interface{}{"aud": aud, "sub": sub, "exp": exp}
	payloadBytes, _ := json.Marshal(payloadMap)
	body := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := header + "." + body
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	return signingInput + "." + sig
}

func TestJWTAuth(t *testing.T) {
	key := signingSecret
	tok := makeHS256Token("aud1", "user1", key, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("KEY", key)
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:KEY"}, "audience": "aud1"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	id, ok := p.Identify(r, cfg)
	if !ok || id != "user1" {
		t.Fatalf("unexpected identifier %s", id)
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestJWTAuthFail(t *testing.T) {
	key := signingSecret
	tok := makeHS256Token("aud1", "user1", key, time.Now().Add(-time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("KEY", key)
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:KEY"}, "audience": "aud1"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

const signingSecret = "32-byte-test-signing-secret-12345"

func TestJWTOutgoingAddAuth(t *testing.T) {
	secrets.ClearCache()
	t.Setenv("SIGNING_KEY", signingSecret)
	r := &http.Request{Header: http.Header{}}
	out := JWTAuthOut{}
	params, err := out.ParseParams(map[string]any{
		"secrets": []string{"env:SIGNING_KEY"}, "issuer": "test-issuer", "subject": "alice", "audience": "api",
		"ttl": "90s", "key_id": "key-1", "claims": map[string]any{"rights": []string{"read", "write"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fields := params.(*outParams).OutgoingFields(); len(fields.Headers) != 1 || fields.Headers[0] != "Authorization" {
		t.Fatalf("wrong declared output: %+v", fields)
	}
	before := time.Now().Unix()
	var previous string
	for range 2 {
		if err := out.AddAuth(t.Context(), r, params); err != nil {
			t.Fatal(err)
		}
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || raw == previous || strings.Contains(raw, signingSecret) {
			t.Fatal("expected a fresh signed bearer token")
		}
		previous = raw
		header, claims := checkSignedToken(t, raw, "HS256", []byte(signingSecret))
		if header["kid"] != "key-1" || claims["iss"] != "test-issuer" || claims["sub"] != "alice" || claims["aud"] != "api" || claims["jti"] == "" || claims["jti"] == nil || len(claims["rights"].([]any)) != 2 {
			t.Fatalf("unexpected header or claims: %v %v", header, claims)
		}
		iat := int64(claims["iat"].(float64))
		if iat < before || iat > time.Now().Unix() || int64(claims["exp"].(float64))-iat != 90 {
			t.Fatal("unexpected token lifetime")
		}
	}
}

func TestVerifyHS256(t *testing.T) {
	secrets.ClearCache()
	t.Setenv("JWT_VERIFY_HMAC", signingSecret)
	j := JWTAuth{}
	cfg, err := j.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"env:JWT_VERIFY_HMAC"}})
	if err != nil {
		t.Fatal(err)
	}
	token := makeHS256Token("a", "s", signingSecret, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + token}}}
	if _, ok := j.Identify(r, cfg); ok {
		t.Fatal("identified before authentication")
	}
	if !j.Authenticate(t.Context(), r, cfg) {
		t.Fatal("valid signature rejected")
	}
	r.Header.Set("Authorization", "Bearer "+token+"bad")
	if j.Authenticate(t.Context(), r, cfg) {
		t.Fatal("invalid signature accepted")
	}
	if _, ok := j.Identify(r, cfg); ok {
		t.Fatal("identified a changed token")
	}
}

func TestJWTIdentifyNoSub(t *testing.T) {
	key := signingSecret
	// token without sub claim
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"a","exp":` + fmt.Sprint(time.Now().Add(time.Hour).Unix()) + `}`))
	sigInput := header + "." + payload
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(sigInput))
	sig := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	tok := sigInput + "." + sig
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("JWT_SUBJECT_KEY", key)
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:JWT_SUBJECT_KEY"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("auth should pass")
	}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected empty id, got %s", id)
	}
}

func TestJWTParseParamsDefaultsAndError(t *testing.T) {
	if _, err := (&JWTAuth{}).ParseParams(map[string]any{"secrets": []string{"env:KEY"}, "algorithm": "HS256", "websocket_cookie": "sid"}); err == nil {
		t.Fatal("accepted missing origins")
	}
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:X"}})
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.(*inParams)
	if in.Header != "Authorization" || in.Prefix != "Bearer " {
		t.Fatalf("unexpected defaults: %v", in)
	}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error")
	}
}

func makeRS256TokenClaims(t *testing.T, key *rsa.PrivateKey, aud, iss, sub string, exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	claims := map[string]interface{}{"aud": aud, "iss": iss, "sub": sub, "exp": exp}
	payloadBytes, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := header + "." + payload
	hash := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + signature
}

// failPlugin simulates a failing secrets provider.
type failPlugin struct{}

func (failPlugin) Prefix() string                               { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) { return "", fmt.Errorf("fail") }

func TestJWTAuthRS256(t *testing.T) {
	secrets.ClearCache()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tok := makeRS256TokenClaims(t, key, "aud", "iss", "user", time.Now().Add(time.Hour).Unix())
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	t.Setenv("PUB", string(pemBytes))
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "RS256", "secrets": []string{"env:PUB"}, "audience": "aud", "issuer": "iss"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	if id, ok := p.Identify(r, cfg); !ok || id != "user" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestJWTAuthRS256PKCS1PublicKey(t *testing.T) {
	secrets.ClearCache()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tok := makeRS256TokenClaims(t, key, "aud", "iss", "user", time.Now().Add(time.Hour).Unix())
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})
	t.Setenv("PKCS1", string(pemBytes))
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "RS256", "secrets": []string{"env:PKCS1"}, "audience": "aud", "issuer": "iss"})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed with RSA PUBLIC KEY")
	}
}

func TestJWTAuthRejectsHS256WithRSAPublicKeySecret(t *testing.T) {
	secrets.ClearCache()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	publicKey := string(pemBytes)
	tok := makeHS256Token("aud", "user", publicKey, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("PUB", publicKey)
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:PUB"}, "audience": "aud"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail for HS256 token signed with RSA public key")
	}
}

func TestJWTAuthUnsupportedAlgo(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	tok := header + "." + payload + ".sig"
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("K", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:K"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail")
	}
}

func TestJWTOutgoingEdgeCases(t *testing.T) {
	secrets.ClearCache()
	secrets.Register(failPlugin{})
	p := JWTAuthOut{}
	r := &http.Request{Header: http.Header{}}
	// bad params type
	if err := p.AddAuth(context.Background(), r, struct{}{}); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected empty header, got %s", h)
	}
	// missing secrets
	r = &http.Request{Header: http.Header{}}
	if err := p.AddAuth(context.Background(), r, &outParams{}); err == nil {
		t.Fatal("expected error")
	}
	if h := r.Header.Get("Authorization"); h != "" {
		t.Fatalf("expected empty header, got %s", h)
	}
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"fail:oops"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(t.Context(), r, cfg); err == nil || r.Header.Get("Authorization") != "" {
		t.Fatal("expected key load failure")
	}
	t.Setenv("OUT_CUSTOM", signingSecret)
	cfg, err = p.ParseParams(map[string]any{"secrets": []string{"env:OUT_CUSTOM"}, "header": "Authz", "prefix": "pre "})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(t.Context(), r, cfg); err != nil {
		t.Fatal(err)
	}
	raw, ok := strings.CutPrefix(r.Header.Get("Authz"), "pre ")
	if !ok {
		t.Fatal("missing custom prefix")
	}
	checkSignedToken(t, raw, "HS256", []byte(signingSecret))
}

func TestJWTOutgoingParseParams(t *testing.T) {
	p := JWTAuthOut{}
	t.Setenv("TOK", "tok")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}})
	if err != nil {
		t.Fatal(err)
	}
	out := cfg.(*outParams)
	if out.Header != "Authorization" || out.Prefix != "Bearer " {
		t.Fatalf("unexpected defaults: %#v", out)
	}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
	if req := p.RequiredParams(); len(req) != 1 || req[0] != "secrets" {
		t.Fatalf("unexpected required params: %v", req)
	}
	if opt := p.OptionalParams(); !slices.Contains(opt, "header") || !slices.Contains(opt, "algorithm") {
		t.Fatalf("unexpected optional params: %v", opt)
	}
}

func makeHS256ClaimsToken(key string, claims map[string]interface{}) string {
	payloadBytes, _ := json.Marshal(claims)
	return signHS256Payload(key, payloadBytes)
}

func signHS256Payload(key string, payloadBytes []byte) string {
	return signHS256Parts(key, `{"alg":"HS256"}`, payloadBytes)
}

func signHS256Parts(key, rawHeader string, payloadBytes []byte) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(rawHeader))
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := header + "." + payload
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	return signingInput + "." + sig
}

func TestJWTProtectedHeader(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("HEADER_KEY", signingSecret)
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"env:HEADER_KEY"}, "require_exp": false})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	for _, tc := range []struct {
		header string
		valid  bool
	}{
		{`{"alg":"HS256","typ":"at+jwt","key":{"tag":"v1"}}`, true},
		{`{"alg":"HS256","alg":"HS256"}`, false},
		{`{"alg":"HS256","kid":"v1","k\u0069d":"v2"}`, false},
		{`{"alg":"HS256","kid":"\ud800"}`, false},
		{`{"alg":"HS256","b64":true,"crit":["b64"]}`, true},
		{`{"alg":"HS256","b64":false}`, false},
		{`{"alg":"HS256","b64":false,"crit":["b64"]}`, false},
	} {
		raw := signHS256Parts(signingSecret, tc.header, []byte(`{"sub":"caller"}`))
		r.Header.Set("Authorization", "Bearer "+raw)
		ok := p.Authenticate(t.Context(), r, cfg)
		id, identified := p.Identify(r, cfg)
		if ok != tc.valid || identified != tc.valid || (tc.valid && id != "caller") {
			t.Errorf("unexpected result for %s", tc.header)
		}
	}
}

func TestJWTClaimIdentity(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("CLAIM_ID_KEY", signingSecret)
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]any{
		"algorithm": "HS256", "secrets": []string{"env:CLAIM_ID_KEY"}, "require_exp": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	for _, tc := range []struct {
		claims string
		wantID string
	}{
		{`{"sub":"\ud83d\ude80\ufffd","SUB":"other"}`, "\U0001f680\ufffd"},
		{`{"sub":"a\ud800"}`, ""},
		{`{"sub":"a\udfff"}`, ""},
		{"{\"sub\":\"a\xff\"}", ""},
		{`{"sub":"one","s\u0075b":"two"}`, ""},
		{`{"sub":"a","sub":"a"}`, ""},
		{`{"sub":"a","ext":{"id":1,"id":2}}`, ""},
		{`null`, ""},
		{`{"sub":"user","aud":["first","second"]}`, "user"},
	} {
		raw := signHS256Payload(signingSecret, []byte(tc.claims))
		r.Header.Set("Authorization", "Bearer "+raw)
		accepted := p.Authenticate(t.Context(), r, cfg)
		id, ok := p.Identify(r, cfg)
		if accepted != (tc.wantID != "") || ok != accepted || id != tc.wantID {
			t.Errorf("claims %q returned valid=%v id=%q", tc.claims, accepted, id)
		}
	}
}

func BenchmarkJWTVerification(b *testing.B) {
	secrets.ClearCache()
	b.Cleanup(secrets.ClearCache)
	b.Setenv("JWT_VERIFY_ACTIVE", signingSecret)
	b.Setenv("JWT_VERIFY_OLD", strings.Repeat("x", 32))
	p := JWTAuth{}
	for _, tc := range []struct {
		name  string
		refs  []string
		extra any
	}{
		{"single", []string{"env:JWT_VERIFY_ACTIVE"}, nil},
		{"rotating", []string{"env:JWT_VERIFY_OLD", "env:JWT_VERIFY_ACTIVE"}, nil},
		{"nested", []string{"env:JWT_VERIFY_ACTIVE"}, map[string]any{"features": strings.Split(strings.Repeat("enabled ", 64), " ")}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg, err := p.ParseParams(map[string]any{"algorithm": "HS256", "secrets": tc.refs, "issuer": "issuer", "audience": "api"})
			if err != nil {
				b.Fatal(err)
			}
			claims := map[string]any{"sub": "alice", "iss": "issuer", "aud": "api", "exp": time.Now().Add(time.Hour).Unix()}
			if tc.extra != nil {
				claims["ext"] = tc.extra
			}
			raw := makeHS256ClaimsToken(signingSecret, claims)
			h := http.Header{"Authorization": {"Bearer " + raw}}
			b.ReportAllocs()
			for b.Loop() {
				r := &http.Request{Header: h}
				if !p.Authenticate(b.Context(), r, cfg) {
					b.Fatal("valid credential rejected")
				}
				if id, ok := p.Identify(r, cfg); !ok || id != "alice" {
					b.Fatal("missing subject")
				}
			}
		})
	}
}

func TestJWTAuthAudienceIssuerMismatch(t *testing.T) {
	key := signingSecret
	claims := map[string]interface{}{
		"aud": "aud1",
		"iss": "iss1",
		"sub": "sub",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	tok := makeHS256ClaimsToken(key, claims)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("JWT_CLAIMS_KEY", key)
	cfgGood, _ := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:JWT_CLAIMS_KEY"}, "audience": "aud1", "issuer": "iss1"})
	if !p.Authenticate(context.Background(), r, cfgGood) {
		t.Fatal("expected success")
	}
	cfgAud, _ := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:JWT_CLAIMS_KEY"}, "audience": "other"})
	if p.Authenticate(context.Background(), r, cfgAud) {
		t.Fatal("audience mismatch should fail")
	}
	cfgIss, _ := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:JWT_CLAIMS_KEY"}, "issuer": "other"})
	if p.Authenticate(context.Background(), r, cfgIss) {
		t.Fatal("issuer mismatch should fail")
	}
}

func TestJWTAuthSecretLoadFail(t *testing.T) {
	secrets.ClearCache()
	secrets.Register(failPlugin{})
	tok := makeHS256Token("aud", "u", "key", time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"fail:oops"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure when secret load fails")
	}
}

func TestJWTIdentifyBadInput(t *testing.T) {
	p := JWTAuth{}
	cfg := &inParams{Header: "Authorization", Prefix: "Bearer "}
	r := &http.Request{Header: http.Header{"Authorization": []string{"tok"}}}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected empty id for missing prefix, got %s", id)
	}
	r = &http.Request{Header: http.Header{"Authorization": []string{"Bearer bad"}}}
	if id, ok := p.Identify(r, cfg); ok || id != "" {
		t.Fatalf("expected empty id for malformed token, got %s", id)
	}
}

func TestJWTAuthCustomHeaderPrefix(t *testing.T) {
	secrets.ClearCache()
	key := signingSecret
	claims := map[string]interface{}{
		"aud": "a",
		"sub": "user",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	tok := makeHS256ClaimsToken(key, claims)
	r := &http.Request{Header: http.Header{"Authz": []string{"Token " + tok}}}
	p := JWTAuth{}
	t.Setenv("JWT_CUSTOM_HEADER_KEY", key)
	cfg, err := p.ParseParams(map[string]interface{}{
		"algorithm": "HS256", "secrets": []string{"env:JWT_CUSTOM_HEADER_KEY"},
		"header": "Authz",
		"prefix": "Token ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	if id, ok := p.Identify(r, cfg); !ok || id != "user" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestJWTAuthNoExpOrInvalidExp(t *testing.T) {
	secrets.ClearCache()
	key := signingSecret
	p := JWTAuth{}
	t.Setenv("JWT_EXP_KEY", key)
	cfg, err := p.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:JWT_EXP_KEY"}})
	if err != nil {
		t.Fatal(err)
	}

	claims := map[string]interface{}{"aud": "a", "sub": "u"}
	tok := makeHS256ClaimsToken(key, claims)
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("accepted a missing exp by default")
	}
	noExpiry, err := p.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"env:JWT_EXP_KEY"}, "require_exp": false})
	if err != nil || !p.Authenticate(t.Context(), r, noExpiry) {
		t.Fatal("explicit expiry opt-out failed", err)
	}

	claims["exp"] = "notanumber"
	tok = makeHS256ClaimsToken(key, claims)
	r = &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	if p.Authenticate(context.Background(), r, cfg) || p.Authenticate(t.Context(), r, noExpiry) {
		t.Fatal("non numeric exp should be rejected")
	}
}

func TestJWTOutgoingAddAuthMultipleSecrets(t *testing.T) {
	secrets.ClearCache()
	r := &http.Request{Header: http.Header{}}
	p := JWTAuthOut{}
	t.Setenv("TOK1", signingSecret+"1")
	t.Setenv("TOK2", signingSecret+"2")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK1", "env:TOK2"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddAuth(context.Background(), r, cfg); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatal("expected a compact JWS")
	}
	for _, k := range []string{signingSecret + "1", signingSecret + "2"} {
		mac := hmac.New(sha256.New, []byte(k))
		mac.Write([]byte(parts[0] + "." + parts[1]))
		if parts[2] == base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) {
			return
		}
	}
	t.Fatal("token was not signed with either configured key")
}

func TestJWTAuthMultipleSecrets(t *testing.T) {
	secrets.ClearCache()
	keyGood := signingSecret
	keyBad := signingSecret + "-different"
	tok := makeHS256Token("aud", "id", keyGood, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Bearer " + tok}}}
	p := JWTAuth{}
	t.Setenv("GOOD", keyGood)
	t.Setenv("BAD", keyBad)
	cfg, err := p.ParseParams(map[string]interface{}{
		"algorithm": "HS256", "secrets": []string{"env:BAD", "env:GOOD"},
		"audience": "aud",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed with second secret")
	}
	if id, ok := p.Identify(r, cfg); !ok || id != "id" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestJWTParseParamsUnknownField(t *testing.T) {
	p := JWTAuth{}
	if _, err := p.ParseParams(map[string]interface{}{
		"algorithm": "HS256", "secrets": []string{"env:X"},
		"unknown": true,
	}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestJWTAuthenticateInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"tok"}}}
	p := JWTAuth{}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected failure for wrong params")
	}
}

func TestJWTIdentifyWrongParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"tok"}}}
	p := JWTAuth{}
	if id, ok := p.Identify(r, 5); ok || id != "" {
		t.Fatalf("unexpected id %s", id)
	}
}

func TestJWTOutgoingParseParamsUnknownField(t *testing.T) {
	p := JWTAuthOut{}
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:X"}, "extra": true}); err == nil {
		t.Fatal("expected error")
	}
}
func TestJWTStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"Authorization": []string{"tok"}}}
	j := JWTAuth{}
	j.StripAuth(r, nil)
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params nil")
	}
	j.StripAuth(r, struct{}{})
	if r.Header.Get("Authorization") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestJWTAuthenticatePrefixMismatchAndParseError(t *testing.T) {
	key := signingSecret
	tok := makeHS256Token("a", "u", key, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": []string{"Token " + tok}}}
	j := JWTAuth{}
	t.Setenv("K", key)
	cfg, _ := j.ParseParams(map[string]interface{}{"algorithm": "HS256", "secrets": []string{"env:K"}, "prefix": "Bearer ", "header": "Authorization"})
	if j.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected prefix mismatch to fail")
	}
	r.Header.Set("Authorization", "Bearer badtoken")
	if j.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected malformed token to fail")
	}
}

func TestJWTExplicitVerificationPolicy(t *testing.T) {
	in := JWTAuth{}
	refs := []string{"env:VERIFY_POLICY_KEY"}
	if _, err := in.ParseParams(map[string]any{"secrets": refs}); err == nil {
		t.Error("accepted a missing verification algorithm")
	}
	exp := time.Now().Add(time.Hour).Unix()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ alg, material, token string }{
		{"HS256", "short", makeHS256Token("api", "bob", "short", exp)},
		{"RS256", pemKey("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&key.PublicKey)), makeRS256TokenClaims(t, key, "api", "iss", "bob", exp)},
		{"PS256", "invalid PEM", makeHS256Token("api", "bob", signingSecret, exp)},
		{"RS256", "invalid PEM", makeRS256TokenClaims(t, key, "api", "iss", "bob", exp)},
	}
	for _, tc := range cases {
		secrets.ClearCache()
		t.Setenv("VERIFY_POLICY_KEY", tc.material)
		cfg, err := in.ParseParams(map[string]any{"algorithm": tc.alg, "secrets": refs})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + tc.token}}}
		if in.Authenticate(t.Context(), r, cfg) {
			t.Errorf("accepted an insufficient or mismatched %s verification key", tc.alg)
		}
	}
}

func TestJWTExplicitPrefixCase(t *testing.T) {
	t.Setenv("CASE_SIGNING_KEY", signingSecret)
	in, out := JWTAuth{}, JWTAuthOut{}
	for _, prefix := range []string{"", "Custom ", "bearer "} {
		params := map[string]any{"Secrets": []string{"env:CASE_SIGNING_KEY"}, "Algorithm": "HS256", "Header": "X-Auth", "PREFIX": prefix}
		sign, err := out.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		verify, err := in.ParseParams(params)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{}}
		if err := out.AddAuth(t.Context(), r, sign); err != nil {
			t.Fatal(err)
		}
		token, ok := strings.CutPrefix(r.Header.Get("X-Auth"), prefix)
		if !ok || strings.Contains(token, " ") {
			t.Fatalf("ignored prefix %q", prefix)
		}
		if prefix == "bearer " {
			r.Header.Set("X-Auth", "BEARER    "+token)
		}
		if !in.Authenticate(t.Context(), r, verify) {
			t.Fatalf("failed to verify with prefix %q", prefix)
		}
	}
}

func TestJWTCertificateBinding(t *testing.T) {
	t.Setenv("KEY", signingSecret)
	plugin := JWTAuth{}
	leaf := &x509.Certificate{Raw: []byte("listener peer")}
	sum := sha256.Sum256(leaf.Raw)
	claims := map[string]any{"sub": "worker", "exp": time.Now().Add(time.Hour).Unix()}
	plain := makeHS256ClaimsToken(signingSecret, claims)
	claims["cnf"] = map[string]string{"x5t#S256": base64.RawURLEncoding.EncodeToString(sum[:])}
	bound := makeHS256ClaimsToken(signingSecret, claims)
	for _, required := range []bool{false, true} {
		cfg, err := plugin.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"env:KEY"}, "require_certificate_binding": required})
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + bound}}}
		if plugin.Authenticate(t.Context(), r, cfg) {
			t.Fatal("accepted bound token without client certificate")
		}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if !plugin.Authenticate(t.Context(), r, cfg) {
			t.Fatal("matched certificate rejected")
		}
		if id, ok := plugin.Identify(r, cfg); !ok || id != "worker" {
			t.Fatal("certificate replaced signed identity")
		}
		r.TLS = nil
		if plugin.Authenticate(t.Context(), r, cfg) {
			t.Fatal("lost peer accepted")
		}
		if _, ok := plugin.Identify(r, cfg); ok {
			t.Fatal("failed proof retained subject")
		}
		r.Header.Set("Authorization", "Bearer "+plain)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if plugin.Authenticate(t.Context(), r, cfg) == required {
			t.Fatal("incorrect policy for ordinary token")
		}
	}
}
