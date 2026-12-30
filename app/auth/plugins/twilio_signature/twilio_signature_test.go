package twiliosignature

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func sign(urlStr string, form url.Values, secret string) string {
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	base := urlStr
	for _, k := range keys {
		for _, v := range form[k] {
			base += k + v
		}
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write([]byte(base))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestTwilioSignatureAuth(t *testing.T) {
	form := url.Values{"Body": []string{"hello"}}
	urlStr := "/path"
	sig := sign("http://callback.test"+urlStr, form, "tok")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := TwilioSignatureAuth{}
	t.Setenv("TOK", "tok")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("X-Twilio-Signature"); h != "" {
		t.Fatalf("expected header stripped, got %s", h)
	}
}

func TestCanonicalStringUsesCachedBody(t *testing.T) {
	body := []byte("B=two&A=one")
	r := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/callback"},
		Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded; charset=utf-8"}},
		Body:   io.NopCloser(strings.NewReader("unread")),
	}

	got, ok := canonicalString(r, "https://test.example", body)
	if !ok || got != "https://test.example/callbackAoneBtwo" {
		t.Fatalf("unexpected canonical string %q", got)
	}

	remaining, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("unexpected body read error: %v", err)
	}
	if string(remaining) != "unread" {
		t.Fatalf("canonicalString consumed request body: %q", string(remaining))
	}
}

func TestCanonicalStringNoFormReturnsURL(t *testing.T) {
	r := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/callback", RawQuery: "q=1"},
		Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
	}

	if got, ok := canonicalString(r, "https://test.example", nil); !ok || got != "https://test.example/callback?q=1" {
		t.Fatalf("unexpected canonical string %q", got)
	}
}

func TestParseCanonicalFormBranches(t *testing.T) {
	preParsed := httptest.NewRequest(http.MethodPost, "/hook", nil)
	preParsed.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	preParsed.PostForm = url.Values{"A": {"one"}}
	form, ok := parseCanonicalForm(preParsed, []byte("A=actual"))
	if !ok || form.Get("A") != "actual" {
		t.Fatalf("used stale form %v", form)
	}

	unsupportedMethod := &http.Request{
		Method: http.MethodGet,
		Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
	}
	if form, ok := parseCanonicalForm(unsupportedMethod, []byte("A=one")); ok || form != nil {
		t.Fatalf("expected unsupported method to skip form, got %v %t", form, ok)
	}

	unsupportedMedia := &http.Request{
		Method: http.MethodPost,
		Header: http.Header{"Content-Type": []string{"text/plain"}},
	}
	if form, ok := parseCanonicalForm(unsupportedMedia, []byte("A=one")); ok || form != nil {
		t.Fatalf("expected unsupported media type to skip form, got %v %t", form, ok)
	}

	malformedForm := &http.Request{
		Method: http.MethodPost,
		Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
	}
	if form, ok := parseCanonicalForm(malformedForm, []byte("A=%zz")); ok || form != nil {
		t.Fatalf("expected malformed form to fail, got %v %t", form, ok)
	}
}

func TestTwilioSignatureAuthenticatePreservesBody(t *testing.T) {
	form := url.Values{"Body": []string{"hello"}, "From": []string{"+15551234567"}}
	urlStr := "/path"
	sig := sign("http://callback.test"+urlStr, form, "tok")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := TwilioSignatureAuth{}
	t.Setenv("TOK", "tok")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TOK"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}

	remaining, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("unexpected body read error: %v", err)
	}
	if string(remaining) != body {
		t.Fatalf("expected body to remain %q, got %q", body, string(remaining))
	}
}

func TestTwilioSignatureAuthFail(t *testing.T) {
	form := url.Values{"Foo": []string{"bar"}}
	urlStr := "/cb"
	sig := sign("http://callback.test"+urlStr, form, "bad")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := TwilioSignatureAuth{}
	t.Setenv("TWILIO_EXPECTED_KEY", "good")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:TWILIO_EXPECTED_KEY"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestTwilioSignatureDefaults(t *testing.T) {
	p := TwilioSignatureAuth{}
	t.Setenv("S", "x")
	cfgI, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := cfgI.(*twilioSigParams)
	if !ok {
		t.Fatalf("wrong type %T", cfgI)
	}
	if cfg.Header != "X-Twilio-Signature" {
		t.Fatalf("unexpected header %s", cfg.Header)
	}
}

func TestTwilioSignatureMissingHeader(t *testing.T) {
	r := &http.Request{Header: http.Header{}, URL: &url.URL{Path: "/p"}, Body: io.NopCloser(strings.NewReader(""))}
	p := TwilioSignatureAuth{}
	t.Setenv("S", "tok")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure without header")
	}
}

func TestTwilioSignatureParseParamsMissingSecrets(t *testing.T) {
	p := TwilioSignatureAuth{}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestTwilioSignatureRequiredParams(t *testing.T) {
	p := TwilioSignatureAuth{}
	if got := p.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params %v", got)
	}
}

func TestTwilioSignatureOptionalParams(t *testing.T) {
	p := TwilioSignatureAuth{}
	if got := p.OptionalParams(); len(got) != 3 || got[0] != "header" || got[1] != "algo" || got[2] != "public_origin" {
		t.Fatalf("unexpected optional params %v", got)
	}
}

func TestTwilioSignatureInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"X-Twilio-Signature": []string{"sig"}}, URL: &url.URL{Path: "/"}, Body: io.NopCloser(strings.NewReader(""))}
	p := TwilioSignatureAuth{}
	if p.Authenticate(context.Background(), r, nil) {
		t.Fatal("expected false for nil params")
	}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected false for wrong type")
	}
}

func TestTwilioSignatureStripAuthInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{"X-Twilio-Signature": []string{"sig"}}}
	p := TwilioSignatureAuth{}
	p.StripAuth(r, nil)
	if r.Header.Get("X-Twilio-Signature") == "" {
		t.Fatal("header should remain when params nil")
	}
	p.StripAuth(r, struct{}{})
	if r.Header.Get("X-Twilio-Signature") == "" {
		t.Fatal("header should remain when params wrong type")
	}
}

func TestTwilioSignatureMultipleSecrets(t *testing.T) {
	form := url.Values{"A": []string{"b"}}
	urlStr := "/m"
	sig := sign("http://callback.test"+urlStr, form, "good")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := TwilioSignatureAuth{}
	t.Setenv("BAD", "bad")
	t.Setenv("GOOD", "good")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:BAD", "env:GOOD"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth using second secret")
	}
}

func TestTwilioSignatureParseParamsUnknownField(t *testing.T) {
	p := TwilioSignatureAuth{}
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestTwilioSignatureAuthenticateBodyError(t *testing.T) {
	form := url.Values{"B": []string{"c"}}
	urlStr := "/bodyerr"
	sig := sign("http://callback.test"+urlStr, form, "tok")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}

	old := authplugins.MaxBodySize
	authplugins.MaxBodySize = 1
	defer func() { authplugins.MaxBodySize = old }()

	p := TwilioSignatureAuth{}
	t.Setenv("T", "tok")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:T"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure due to body error")
	}
}

func TestTwilioSignatureSecretLoadError(t *testing.T) {
	form := url.Values{"Q": []string{"v"}}
	urlStr := "/loaderr"
	sig := sign("http://callback.test"+urlStr, form, "tok")
	body := form.Encode()
	r := &http.Request{Method: "POST", Host: "callback.test", URL: &url.URL{Path: urlStr}, Header: http.Header{
		"X-Twilio-Signature": []string{sig},
		"Content-Type":       []string{"application/x-www-form-urlencoded"},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := TwilioSignatureAuth{}
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:MISSING"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth failure when secret load fails")
	}
}

func BenchmarkCanonicalStringLargeForm(b *testing.B) {
	form := make(url.Values, 2000)
	for i := 0; i < 2000; i++ {
		form.Set("Field"+strconv.Itoa(i), strings.Repeat("x", 24))
	}
	body := []byte(form.Encode())
	r := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Path: "/callback", RawQuery: "q=1"},
		Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := canonicalString(r, "https://callback.test", body); !ok {
			b.Fatal("invalid fixture")
		}
	}
}

func TestTwilioServerRequest(t *testing.T) {
	t.Setenv("TWILIO_TEST_KEY", "sample")
	plugin := TwilioSignatureAuth{}
	const path = "/hook/a%2Fb?z=%2B&a=one+two"
	form := url.Values{"Body": {"hello world"}, "From": {"+12125550123"}}
	for _, origin := range []string{"", "https://public.example/"} {
		cfg, err := plugin.ParseParams(map[string]any{"secrets": []string{"env:TWILIO_TEST_KEY"}, "public_origin": origin})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.IsAbs() || !plugin.Authenticate(r.Context(), r, cfg) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != form.Encode() {
				t.Error("body changed")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		base := strings.TrimSuffix(origin, "/")
		if base == "" {
			base = srv.URL
		}
		for _, target := range []string{base + path, path, "https://spoofed.example" + path, base + "/hook/a/b?z=%2B&a=one+two", base + "/hook/a%2Fb?a=one+two&z=%2B"} {
			req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+path, strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
			req.Header.Set("X-Forwarded-Host", "spoofed.example")
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Twilio-Signature", sign(target, form, "sample"))
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			want := http.StatusUnauthorized
			if target == base+path {
				want = http.StatusNoContent
			}
			if resp.StatusCode != want {
				t.Fatalf("%s got %d, want %d", target, resp.StatusCode, want)
			}
		}
	}
}

func TestTwilioSignedRawBody(t *testing.T) {
	t.Setenv("TWILIO_JSON", "sample")
	plugin := TwilioSignatureAuth{}
	cfg, err := plugin.ParseParams(map[string]any{"secrets": []string{"env:TWILIO_JSON"}, "algo": "sha256", "header": "X-Verify"})
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"body":"hello"}`
	digest := sha256.Sum256([]byte(body))
	query := "bodySHA256=" + hex.EncodeToString(digest[:])
	for _, tc := range []struct {
		q, payload string
		ok         bool
	}{
		{query, body, true}, {query, body + " ", false}, {query, "", false}, {query + "&" + query, body, false},
		{"", body, false}, {"bodySHA256=", body, false}, {"bodySHA256=" + strings.Repeat("x", 64), body, false},
		{"bodySHA256=%zz", body, false}, {"x=1", "", true},
	} {
		target := "https://test.example/hook?" + tc.q
		req := httptest.NewRequest("POST", target, strings.NewReader(tc.payload))
		req.Header.Set("Content-Type", "application/json")
		mac := hmac.New(sha256.New, []byte("sample"))
		io.WriteString(mac, target)
		req.Header.Set("X-Verify", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		if plugin.Authenticate(t.Context(), req, cfg) != tc.ok {
			t.Errorf("unexpected validation for %q with payload %q", tc.q, tc.payload)
		}
		req.Header.Set("X-Verify", sign(target, nil, "sample"))
		if plugin.Authenticate(t.Context(), req, cfg) {
			t.Error("permitted a different algorithm")
		}
	}
}

func TestTwilioRejectsAmbiguousRequest(t *testing.T) {
	p := TwilioSignatureAuth{}
	t.Setenv("TWILIO_REJECT", "sample")
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:TWILIO_REJECT"}})
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://test.example/hook"
	for _, body := range []string{"a=%zz", "=empty", "a=1&a=2", "&&", "a=1;b=2"} {
		req := httptest.NewRequest("POST", target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Twilio-Signature", sign(target, nil, "sample"))
		if _, ok := canonicalString(req, "", []byte(body)); ok || p.Authenticate(t.Context(), req, cfg) {
			t.Fatalf("accepted malformed form %q", body)
		}
	}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = ""
	sig := sign(target, nil, "sample")
	req.Header.Set("X-Twilio-Signature", sig)
	if !p.Authenticate(t.Context(), req, cfg) {
		t.Fatal("valid absolute URL rejected")
	}
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "text/plain")
	if p.Authenticate(t.Context(), req, cfg) {
		t.Fatal("accepted multiple content types")
	}
	req.Header.Del("Content-Type")
	for _, values := range [][]string{{sig, sig}, {strings.Repeat("?", 28)}, {strings.Repeat("a", 28)}} {
		req.Header["X-Twilio-Signature"] = values
		if p.Authenticate(t.Context(), req, cfg) {
			t.Fatal("accepted malformed signature")
		}
	}
	for _, req := range []*http.Request{{}, {URL: &url.URL{Path: "/"}}} {
		if _, ok := canonicalString(req, "", nil); ok {
			t.Fatal("missing target")
		}
	}
}

func TestTwilioConfigValidation(t *testing.T) {
	p := TwilioSignatureAuth{}
	for _, params := range []map[string]any{
		{"header": "bad name"}, {"algo": "md5"}, {"public_origin": "https://user@example.org"},
		{"public_origin": "https://example.org/path"}, {"public_origin": "https://example.org?"},
		{"public_origin": "http://example.org"}, {"public_origin": "https://example.org#"},
		{"public_origin": "https:///"}, {"public_origin": "https://%zz"},
	} {
		params["secrets"] = []string{"env:S"}
		if _, err := p.ParseParams(params); err == nil {
			t.Errorf("accepted %#v", params)
		}
	}
}
