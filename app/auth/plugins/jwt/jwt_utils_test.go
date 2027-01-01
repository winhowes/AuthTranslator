package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Check the wire encoding and signatures independently of the JWT library.
func checkSignedToken(t *testing.T, raw, alg string, public any) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatal("expected three compact JWS segments")
	}
	var decoded [3][]byte
	for i, part := range parts {
		var err error
		decoded[i], err = base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil {
			t.Fatal(err)
		}
	}
	var header, claims map[string]any
	if err := json.Unmarshal(decoded[0], &header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(decoded[1], &claims); err != nil {
		t.Fatal(err)
	}
	if header["typ"] != "JWT" || header["alg"] != alg {
		t.Fatalf("unexpected header: %v", header)
	}
	data := []byte(parts[0] + "." + parts[1])
	hash := sha256.Sum256(data)
	sig := decoded[2]
	valid := false
	switch alg {
	case "HS256":
		mac := hmac.New(sha256.New, public.([]byte))
		mac.Write(data)
		valid = hmac.Equal(mac.Sum(nil), sig)
	case "RS256":
		valid = rsa.VerifyPKCS1v15(public.(*rsa.PublicKey), crypto.SHA256, hash[:], sig) == nil
	case "PS256":
		valid = rsa.VerifyPSS(public.(*rsa.PublicKey), crypto.SHA256, hash[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case "ES256":
		valid = len(sig) == 64 && ecdsa.Verify(public.(*ecdsa.PublicKey), hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case "EdDSA":
		valid = ed25519.Verify(public.(ed25519.PublicKey), data, sig)
	}
	if !valid {
		t.Fatalf("invalid %s signature", alg)
	}
	return header, claims
}

func pemKey(label string, data []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: data}))
}

func TestJWTAsymmetricSignatures(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg string
		key crypto.Signer
	}{
		{"RS256", rsaKey}, {"PS256", rsaKey}, {"ES256", ecKey}, {"EdDSA", edKey},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			secrets.ClearCache()
			t.Cleanup(secrets.ClearCache)
			der, err := x509.MarshalPKCS8PrivateKey(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			priv := pemKey("PRIVATE KEY", der)
			if tc.alg == "RS256" {
				priv = pemKey("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))
			}
			pub, err := x509.MarshalPKIXPublicKey(tc.key.Public())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("JWT_SIGNING", priv)
			t.Setenv("JWT_VERIFY", pemKey("PUBLIC KEY", pub))
			out := JWTAuthOut{}
			sign, err := out.ParseParams(map[string]any{
				"secrets": []string{"env:JWT_SIGNING"}, "algorithm": tc.alg, "subject_from_caller": true,
				"audience": []string{"a", "b"}, "prefix": "",
			})
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Header: http.Header{}}
			if err := out.AddAuth(t.Context(), r, sign); err == nil {
				t.Fatal("expected missing caller to fail")
			}
			if err := out.AddAuth(metrics.WithCaller(t.Context(), "alice"), r, sign); err != nil {
				t.Fatal(err)
			}
			raw := r.Header.Get("Authorization")
			_, claims := checkSignedToken(t, raw, tc.alg, tc.key.Public())
			if claims["sub"] != "alice" {
				t.Fatal("wrong subject")
			}
			in := JWTAuth{}
			verify, err := in.ParseParams(map[string]any{"secrets": []string{"env:JWT_VERIFY"}, "algorithm": tc.alg, "audience": "b", "prefix": "", "require_exp": true})
			if err != nil {
				t.Fatal(err)
			}
			if !in.Authenticate(t.Context(), r, verify) {
				t.Fatal("signature rejected")
			}
			if id, ok := in.Identify(r, verify); !ok || id != "alice" {
				t.Fatal("wrong verified subject")
			}
			r.Header.Set("Authorization", raw+"a")
			if in.Authenticate(t.Context(), r, verify) {
				t.Fatal("modified token accepted")
			}
			r.Header.Set("Authorization", makeHS256Token("b", "alice", pemKey("PUBLIC KEY", pub), time.Now().Add(time.Minute).Unix()))
			if in.Authenticate(t.Context(), r, verify) {
				t.Fatal("accepted unconfigured algorithm")
			}
		})
	}
}

func TestJWTKeyRefresh(t *testing.T) {
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	p := JWTAuthOut{}
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:ROTATING"}, "algorithm": "EdDSA"})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("ROTATING", pemKey("PRIVATE KEY", der))
		secrets.ClearCache()
		r := &http.Request{Header: http.Header{}}
		if err := p.AddAuth(t.Context(), r, cfg); err != nil {
			t.Fatal(err)
		}
		checkSignedToken(t, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "EdDSA", pub)
		if len(cfg.(*outParams).signer.keys.parsed) != 1 {
			t.Fatal("unbounded signing key cache")
		}
	}
}

func TestJWTValidation(t *testing.T) {
	secrets.ClearCache()
	t.Setenv("VALIDATE_KEY", signingSecret)
	in := JWTAuth{}
	args := map[string]any{"secrets": []string{"env:VALIDATE_KEY"}, "algorithm": "HS256", "require_exp": true}
	cfg, err := in.ParseParams(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, claims := range []map[string]any{
		{}, {"exp": 0}, {"exp": time.Now().Unix()}, {"exp": nil}, {"exp": "1234"},
		{"exp": time.Now().Add(time.Hour).Unix(), "nbf": time.Now().Add(time.Minute).Unix()},
		{"exp": time.Now().Add(time.Hour).Unix(), "iat": "yesterday"},
		{"exp": time.Now().Add(time.Hour).Unix(), "nbf": 1e80},
		{"exp": time.Now().Add(time.Hour).Unix(), "iat": -1e80},
		{"exp": 1e80},
		{"exp": time.Now().Add(time.Hour).Unix(), "sub": 42},
		{"exp": time.Now().Add(time.Hour).Unix(), "sub": "*"},
		{"exp": time.Now().Add(time.Hour).Unix(), "sub": "unsafe\nid"},
	} {
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + makeHS256ClaimsToken(signingSecret, claims)}}}
		if in.Authenticate(t.Context(), r, cfg) {
			t.Fatalf("accepted invalid claims %v", claims)
		}
	}
	for _, raw := range []string{"abc", "!.$.#", "e30.e30.sig", "e30.???.sig", "eyJhbGciOiJIUzI1NiJ9.ew.sig", "e30.e30.!!", "unknown token"} {
		r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + raw}}}
		if in.Authenticate(t.Context(), r, cfg) {
			t.Fatal("accepted malformed token")
		}
	}
	token := makeHS256Token("api", "bob", signingSecret, time.Now().Add(time.Hour).Unix())
	r := &http.Request{Header: http.Header{"Authorization": {"bearer " + token, "Bearer " + token}}}
	if in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("accepted duplicate credentials")
	}
	r.Header.Set("Authorization", "bearer "+token)
	if !in.Authenticate(t.Context(), r, cfg) {
		t.Fatal("lowercase bearer should work")
	}
	for _, opt := range []string{"audience", "issuer", "header", "prefix", "require_exp", "leeway"} {
		if !slices.Contains(in.OptionalParams(), opt) {
			t.Fatal(opt)
		}
	}
	if req := in.RequiredParams(); !slices.Equal(req, []string{"secrets", "algorithm"}) {
		t.Fatal(req)
	}
}

func TestJWTInvalidOptionsAndKeyTypes(t *testing.T) {
	in, out := JWTAuth{}, JWTAuthOut{}
	for _, extra := range []map[string]any{{"algorithm": "none"}, {"header": "bad name"}, {"prefix": "bad\r\nheader"}, {"leeway": "-1s"}, {"leeway": "bad"}} {
		extra["secrets"] = []string{"env:KEY"}
		if _, ok := extra["algorithm"]; !ok {
			extra["algorithm"] = "HS256"
		}
		if _, err := in.ParseParams(extra); err == nil {
			t.Fatalf("accepted %v", extra)
		}
	}
	for _, extra := range []map[string]any{
		{"algorithm": "none"}, {"header": "bad name"}, {"prefix": "\n"}, {"ttl": "-1s"}, {"ttl": "20ms"}, {"ttl": "never"},
		{"subject": "static", "subject_from_caller": true}, {"claims": map[string]any{"exp": 99}}, {"claims": map[string]any{"jti": "same"}},
		{"claims": map[string]any{"": "empty"}}, {"audience": []string{""}},
	} {
		extra["secrets"] = []string{"env:KEY"}
		if _, err := out.ParseParams(extra); err == nil {
			t.Fatalf("accepted %v", extra)
		}
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemData := pemKey("PUBLIC KEY", pub)
	for _, alg := range []string{"RS256", "PS256", "EdDSA", "ES256", "HS256"} {
		for _, material := range []string{"", "too short", pemData, pemKey("CERTIFICATE", []byte("invalid")), pemKey("RSA PUBLIC KEY", []byte("invalid"))} {
			secrets.ClearCache()
			t.Setenv("BAD_SIGN_KEY", material)
			cfg, err := out.ParseParams(map[string]any{"secrets": []string{"env:BAD_SIGN_KEY"}, "algorithm": alg})
			if err != nil {
				t.Fatal(err)
			}
			r := &http.Request{Header: http.Header{"Authorization": {"untouched"}}}
			if err := out.AddAuth(t.Context(), r, cfg); err == nil || r.Header.Get("Authorization") != "untouched" {
				t.Fatalf("invalid %s signing key accepted or request modified", alg)
			}
			if alg != "HS256" {
				if _, err := parsePEMKey(alg, material, false); err == nil {
					t.Fatalf("invalid %s public key accepted", alg)
				}
			}
		}
	}
}

func TestJWTLeewayCriticalHeadersAndCanceledSigning(t *testing.T) {
	secrets.ClearCache()
	t.Setenv("CLOCK_KEY", signingSecret)
	p := JWTAuth{}
	cfg, err := p.ParseParams(map[string]any{"algorithm": "HS256", "secrets": []string{"env:CLOCK_KEY"}, "leeway": "1m"})
	if err != nil {
		t.Fatal(err)
	}
	token := makeHS256Token("api", "bob", signingSecret, time.Now().Add(-10*time.Second).Unix())
	r := &http.Request{Header: http.Header{"Authorization": {"Bearer " + token}}}
	if !p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("leeway not honored")
	}
	parts := strings.Split(token, ".")
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","crit":["custom"],"custom":"required"}`))
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	parts[2] = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	r.Header.Set("Authorization", "Bearer "+strings.Join(parts, "."))
	if p.Authenticate(t.Context(), r, cfg) {
		t.Fatal("unsupported critical header accepted")
	}
	s, err := NewSigner([]string{"env:CLOCK_KEY"}, SigningOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Sign(ctx, ""); err != context.Canceled {
		t.Fatalf("canceled signing returned %v", err)
	}
	if _, err := parsePEMKey("unsupported", "", true); err == nil {
		t.Fatal("unsupported asymmetric method accepted")
	}
}

func TestJWTReusesParsedKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cache := keyCache{}
	for range 2 {
		key, err := cache.get("EdDSA", pemKey("PUBLIC KEY", der), false, 1)
		if err != nil || !pub.Equal(key) {
			t.Fatal("failed to reuse EdDSA key", err)
		}
	}
}

func TestLegacyPreparedTokenIsNotASigningKey(t *testing.T) {
	raw := makeHS256Token("api", "alice", signingSecret, time.Now().Add(time.Hour).Unix())
	plugin := JWTAuthOut{}
	cfg, err := plugin.ParseParams(map[string]any{"secrets": []string{"env:PREPARED_TOKEN"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{raw, "Bearer " + raw, "bEaReR   " + raw} {
		t.Setenv("PREPARED_TOKEN", v)
		secrets.ClearCache()
		r := &http.Request{Header: http.Header{}}
		if err := plugin.AddAuth(t.Context(), r, cfg); err == nil || !strings.Contains(err.Error(), "token plugin") || len(r.Header) != 0 {
			t.Fatal("expected actionable migration error", err)
		}
	}
	if isCompactJWT("long.key.material") {
		t.Fatal("rejected ordinary dotted secret")
	}
}

func TestJWTSignerSnapshot(t *testing.T) {
	t.Setenv("JWT_SNAPSHOT", signingSecret)
	refs := []string{"env:JWT_SNAPSHOT"}
	grants := []string{"read", "list"}
	opts := SigningOptions{
		Audience: []string{"one", "two"},
		Claims:   map[string]any{"resource": map[string]any{"grants": grants}, "enabled": true},
	}
	signer, err := NewSigner(refs, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's config must not affect the validated signer.
	refs[0] = "env:JWT_UNCONFIGURED"
	opts.Audience[0] = "another"
	grants[0] = "write"
	raw, err := signer.Sign(t.Context(), "caller")
	if err != nil {
		t.Fatal(err)
	}
	_, claims := checkSignedToken(t, raw, "HS256", []byte(signingSecret))
	if claims["aud"].([]any)[0] != "one" || claims["resource"].(map[string]any)["grants"].([]any)[0] != "read" || claims["enabled"] != true {
		t.Fatal("signed claims changed after configuration")
	}
	opts.Claims["invalid"] = json.Number("not-a-number")
	if _, err := NewSigner(refs, opts); err == nil {
		t.Fatal("invalid JSON value accepted at configuration time")
	}
}

func BenchmarkJWTSigning(b *testing.B) {
	b.Setenv("JWT_BENCHMARK_KEY", signingSecret)
	roles := make([]map[string]any, 32)
	for i := range roles {
		roles[i] = map[string]any{"account": i, "access": []string{"read", "list"}}
	}
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"simple", map[string]any{"scope": "orders.read"}},
		{"nested", map[string]any{"grants": roles}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s, err := NewSigner([]string{"env:JWT_BENCHMARK_KEY"}, SigningOptions{
				Issuer: "proxy", Audience: []string{"orders"}, Claims: tc.claims,
			})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.Sign(b.Context(), "worker"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
