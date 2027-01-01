package envoy_xfcc

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
)

func TestEnvoyXFCCSingleElementAllowed(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://example/ns/default/sa/caller"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"By=spiffe://proxy;URI=spiffe://example/ns/default/sa/caller"}}}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication success")
	}
}

func TestEnvoyXFCCMissingHeaderFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected missing header to fail")
	}
}

func TestEnvoyXFCCDisallowedURIFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://denied"}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected disallowed uri to fail")
	}
}

func TestEnvoyXFCCAuthenticateFailureLogsOnlyHeaderNameAndCount(t *testing.T) {
	var buf bytes.Buffer
	oldLogger := authplugins.SetLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { authplugins.SetLogger(oldLogger) })

	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://internal.example/resource", nil)
	r.Header.Add("X-Forwarded-Client-Cert", "URI=spiffe://denied")
	r.Header.Add("X-Forwarded-Client-Cert", "URI=spiffe://also-denied")
	r.Header.Set("X-Debug-Header", "debug-value")

	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}

	got := buf.String()
	for _, want := range []string{
		`"msg":"envoy_xfcc authentication failed"`,
		`"reason":"authentication_failed"`,
		`"configured_header":"X-Forwarded-Client-Cert"`,
		`"value_count":2`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected log to contain %q; got %s", want, got)
		}
	}
	for _, notWant := range []string{"X-Debug-Header", "debug-value", "spiffe://denied", "spiffe://also-denied"} {
		if strings.Contains(got, notWant) {
			t.Fatalf("expected log to omit %q; got %s", notWant, got)
		}
	}
}

func TestEnvoyXFCCAuthenticateSuccessDoesNotLogHeaders(t *testing.T) {
	var buf bytes.Buffer
	oldLogger := authplugins.SetLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { authplugins.SetLogger(oldLogger) })

	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://internal.example/resource", nil)
	r.Header.Set("X-Forwarded-Client-Cert", "URI=spiffe://allowed")

	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	if got := buf.String(); got != "" {
		t.Fatalf("expected no auth failure log, got %s", got)
	}
}

func TestEnvoyXFCCAuthenticateInvalidParamsFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	if p.Authenticate(context.Background(), nil, struct{}{}) {
		t.Fatal("expected invalid params to fail")
	}
}

func TestEnvoyXFCCIdentifyExtractionFailure(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	id, ok := p.Identify(&http.Request{Header: http.Header{}}, cfg)
	if ok || id != "" {
		t.Fatalf("expected identify failure, got id=%q ok=%v", id, ok)
	}
}

func TestEnvoyXFCCMultipleNonIgnoredURIsFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uri_prefixes": []string{"spiffe://example/"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://example/caller-a,URI=spiffe://example/caller-b"}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected multiple caller identities to fail")
	}
}

func TestEnvoyXFCCMultipleURIFieldsInElementFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uri_prefixes": []string{"spiffe://example/"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://example/caller-a;URI=spiffe://example/caller-b"}}}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected multiple URI fields in one element to fail")
	}
}

func TestEnvoyXFCCIgnoredProxyAndAllowedCallerSucceeds(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uris": []string{"spiffe://cluster.local/ns/team/sa/caller"},
		"ignored_uris": []string{"spiffe://cluster.local/ns/gw/sa/envoy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://cluster.local/ns/gw/sa/envoy,URI=spiffe://cluster.local/ns/team/sa/caller"}}}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected caller URI to be accepted after ignoring gateway URI")
	}
}

func TestEnvoyXFCCQuotedSubjectWithSeparatorsParses(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://example/ns/default/sa/caller"}})
	if err != nil {
		t.Fatal(err)
	}
	value := "By=spiffe://proxy;Subject=\"CN=gw\\\"team\\\";OU=edge,region\";URI=spiffe://example/ns/default/sa/caller"
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{value}}}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected quoted subject separators to not break parser")
	}
}

func TestEnvoyXFCCIdentifyReturnsCallerURI(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uri_prefixes": []string{"spiffe://example/ns/default/"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://example/ns/default/sa/caller"}}}
	id, ok := p.Identify(r, cfg)
	if !ok {
		t.Fatal("expected identify success")
	}
	if id != "spiffe://example/ns/default/sa/caller" {
		t.Fatalf("unexpected id %q", id)
	}
}

func TestEnvoyXFCCMultipleHeaderValuesCombined(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uris": []string{"spiffe://cluster.local/ns/team/sa/caller"},
		"ignored_uris": []string{"spiffe://cluster.local/ns/gateway/sa/envoy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	r.Header.Add("X-Forwarded-Client-Cert", "URI=spiffe://cluster.local/ns/gateway/sa/envoy")
	r.Header.Add("X-Forwarded-Client-Cert", "URI=spiffe://cluster.local/ns/team/sa/caller")
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth success when caller URI is in a later header value")
	}
	id, ok := p.Identify(r, cfg)
	if !ok || id != "spiffe://cluster.local/ns/team/sa/caller" {
		t.Fatalf("unexpected identify result id=%q ok=%v", id, ok)
	}
}

func TestEnvoyXFCCJSONHeaderSupported(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uris": []string{"spiffe://cluster.local/ns/team/sa/caller"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	r.Header.Set("X-Forwarded-Client-Cert", `{"URI":"spiffe://cluster.local/ns/team/sa/caller","Subject":"CN=client"}`)
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected JSON XFCC header to authenticate")
	}
}

func TestEnvoyXFCCJSONArrayWithIgnoredIdentity(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uris": []string{"spiffe://cluster.local/ns/team/sa/caller"},
		"ignored_uris": []string{"spiffe://cluster.local/ns/gateway/sa/envoy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{}}
	r.Header.Set("X-Forwarded-Client-Cert", `[{"URI":"spiffe://cluster.local/ns/gateway/sa/envoy"},{"URI":"spiffe://cluster.local/ns/team/sa/caller"}]`)
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected JSON XFCC array with ignored gateway to authenticate")
	}
}

func TestEnvoyXFCCJSONMalformedOrMixedFails(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uri_prefixes": []string{"spiffe://cluster.local/ns/team/"},
	})
	if err != nil {
		t.Fatal(err)
	}

	malformed := &http.Request{Header: http.Header{}}
	malformed.Header.Set("X-Forwarded-Client-Cert", `{"URI":`)
	if p.Authenticate(context.Background(), malformed, cfg) {
		t.Fatal("expected malformed JSON header to fail")
	}
	duplicateURIKeys := &http.Request{Header: http.Header{}}
	duplicateURIKeys.Header.Set("X-Forwarded-Client-Cert", `{"URI":"spiffe://cluster.local/ns/team/sa/caller","uri":"spiffe://cluster.local/ns/other/sa/caller"}`)
	if p.Authenticate(context.Background(), duplicateURIKeys, cfg) {
		t.Fatal("expected duplicate case-insensitive URI keys to fail")
	}
	duplicateExactURIKeys := &http.Request{Header: http.Header{}}
	duplicateExactURIKeys.Header.Set("X-Forwarded-Client-Cert", `{"URI":"spiffe://cluster.local/ns/other/sa/caller","URI":"spiffe://cluster.local/ns/team/sa/caller"}`)
	if p.Authenticate(context.Background(), duplicateExactURIKeys, cfg) {
		t.Fatal("expected duplicate exact URI keys to fail")
	}
	jsonWithTrailingGarbage := &http.Request{Header: http.Header{}}
	jsonWithTrailingGarbage.Header.Set("X-Forwarded-Client-Cert", `{"URI":"spiffe://cluster.local/ns/team/sa/caller"},URI=spiffe://cluster.local/ns/other/sa/caller`)
	if p.Authenticate(context.Background(), jsonWithTrailingGarbage, cfg) {
		t.Fatal("expected JSON XFCC header with trailing garbage to fail")
	}

	mixed := &http.Request{Header: http.Header{}}
	mixed.Header.Add("X-Forwarded-Client-Cert", `{"URI":"spiffe://cluster.local/ns/team/sa/caller"}`)
	mixed.Header.Add("X-Forwarded-Client-Cert", `URI=spiffe://cluster.local/ns/team/sa/caller`)
	if p.Authenticate(context.Background(), mixed, cfg) {
		t.Fatal("expected mixed JSON/text XFCC header values to fail")
	}
}

func TestEnvoyXFCCJSONCoverageEdges(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{
		"allowed_uri_prefixes": []string{"spiffe://ok/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := extractCallerIdentityFromValues(nil, cfg.(*inParams)); ok {
		t.Fatal("expected empty header values to fail")
	}
	if _, ok := extractCallerIdentityFromValues([]string{"   "}, cfg.(*inParams)); ok {
		t.Fatal("expected blank header value to fail")
	}
	if _, ok := extractCallerIdentityFromValues([]string{""}, cfg.(*inParams)); ok {
		t.Fatal("expected blank text XFCC to fail")
	}
	if detectHeaderFormat("") != headerFormatUnknown {
		t.Fatal("expected unknown format for empty value")
	}
	if detectHeaderFormat("{\"URI\":\"spiffe://ok/a\"}") != headerFormatJSON {
		t.Fatal("expected JSON format detection")
	}
	if detectHeaderFormat("URI=spiffe://ok/a") != headerFormatText {
		t.Fatal("expected text format detection")
	}

	for _, raw := range []string{
		`{"URI":["spiffe://ok/a"]}`,
		`[{"By":"proxy"},{"URI":"spiffe://ok/a"}]`,
		` [ {"uri":["spiffe://ok/a"]} ] `,
	} {
		if id, ok := extractCallerIdentityFromValues([]string{raw}, cfg.(*inParams)); !ok || id != "spiffe://ok/a" {
			t.Errorf("unexpected identity for %s: %q %v", raw, id, ok)
		}
	}
	for _, raw := range []string{
		`["bad"]`, `{"URI":["a","b"]}`, `{"URI":[""]}`, `[`, ``, `[]`,
		`[{"URI":1}]`, `{"URI":1}`, `{"URI":" "}`, `{"URI":"spiffe://ok/a"`,
		`{]`, `{"URI":}`, `{"URI":"spiffe://ok/a",`, `{"URI":"spiffe://ok/a"} trailing`,
		`{"URI":["spiffe://ok/a"`, `{"URI":"spiffe://ok/a","Cert":}`,
		`{"URI":"spiffe://ok/a","URI":"spiffe://ok/a"}`,
	} {
		if id, ok := extractCallerIdentityFromValues([]string{raw}, cfg.(*inParams)); ok || id != "" {
			t.Errorf("accepted invalid or ambiguous identity for %s", raw)
		}
	}
	ids := identities{cfg: cfg.(*inParams)}
	if !ids.readJSON(`{"By":"proxy"}`) || ids.caller != "" {
		t.Fatal("a certificate can omit URI SANs without declaring a caller")
	}
	if ids.readJSON("") {
		t.Fatal("expected empty JSON to fail")
	}
}

func TestEnvoyXFCCStripHeaderWhenEnabled(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]interface{}{"allowed_uris": []string{"spiffe://allowed"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://allowed"}}}
	p.StripAuth(r, cfg)
	if got := r.Header.Get("X-Forwarded-Client-Cert"); got != "" {
		t.Fatalf("expected stripped header, got %q", got)
	}
}

func TestEnvoyXFCCCoverageEdges(t *testing.T) {
	p := EnvoyXFCCAuth{}
	if p.Name() != "envoy_xfcc" {
		t.Fatal("unexpected name")
	}
	if len(p.RequiredParams()) != 0 {
		t.Fatal("expected no required params")
	}
	if len(p.OptionalParams()) != 4 {
		t.Fatal("unexpected optional params")
	}

	if _, err := p.ParseParams(map[string]interface{}{"unknown": true}); err == nil {
		t.Fatal("expected unknown param error")
	}
	if _, err := p.ParseParams(map[string]interface{}{"allowed_uris": "bad"}); err == nil {
		t.Fatal("expected type mismatch")
	}

	cfgAny, err := p.ParseParams(map[string]interface{}{"allowed_uri_prefixes": []string{"spiffe://ok/"}, "header": "X-Custom-XFCC"})
	if err != nil {
		t.Fatal(err)
	}
	cfgAnyTyped := cfgAny.(*inParams)
	if cfgAnyTyped.Header != "X-Custom-XFCC" || len(cfgAnyTyped.AllowedURIPrefix) != 1 || cfgAnyTyped.AllowedURIPrefix[0] != "spiffe://ok/" {
		t.Fatalf("unexpected parsed config: %+v", cfgAnyTyped)
	}
	r := &http.Request{Header: http.Header{}}
	r.Header.Set("X-Custom-XFCC", "URI=spiffe://ok/caller")
	if !isAllowedIdentity("spiffe://ok/caller", cfgAnyTyped) {
		t.Fatal("expected allow-list prefix match")
	}
	if id, ok := extractCallerIdentityFromValues(r.Header.Values("X-Custom-XFCC"), cfgAnyTyped); !ok || id != "spiffe://ok/caller" {
		t.Fatalf("unexpected extract result id=%q ok=%v", id, ok)
	}
	if !p.Authenticate(context.Background(), r, cfgAny) {
		t.Fatal("expected custom header auth success")
	}
	if id, ok := p.Identify(r, nil); ok || id != "" {
		t.Fatal("expected identify false with invalid params")
	}
	p.StripAuth(r, cfgAny)
	if got := r.Header.Get("X-Custom-XFCC"); got != "" {
		t.Fatal("expected header stripped")
	}
	p.StripAuth(r, nil)

	malformed := &http.Request{Header: http.Header{}}
	malformed.Header.Set("X-Custom-XFCC", "URI=\"unterminated")
	if p.Authenticate(context.Background(), malformed, cfgAny) {
		t.Fatal("expected malformed quote to fail")
	}
	badField := &http.Request{Header: http.Header{}}
	badField.Header.Set("X-Custom-XFCC", "URI=spiffe://ok/caller;NoEquals")
	if p.Authenticate(context.Background(), badField, cfgAny) {
		t.Fatal("expected malformed field to fail")
	}
	noURI := &http.Request{Header: http.Header{}}
	noURI.Header.Set("X-Custom-XFCC", "By=spiffe://proxy")
	if p.Authenticate(context.Background(), noURI, cfgAny) {
		t.Fatal("expected no URI to fail")
	}
	emptyElem := &http.Request{Header: http.Header{}}
	emptyElem.Header.Set("X-Custom-XFCC", "URI=spiffe://ok/caller,")
	if p.Authenticate(context.Background(), emptyElem, cfgAny) {
		t.Fatal("expected trailing separator to fail")
	}
	quotedURI := &http.Request{Header: http.Header{}}
	quotedURI.Header.Set("X-Custom-XFCC", "URI=\"spiffe://ok/caller\"")
	if !p.Authenticate(context.Background(), quotedURI, cfgAny) {
		t.Fatal("expected quoted URI to succeed")
	}
	escapedURI := &http.Request{Header: http.Header{}}
	escapedURI.Header.Set("X-Custom-XFCC", "URI=\"spiffe://ok\\/caller\"")
	if !p.Authenticate(context.Background(), escapedURI, cfgAny) {
		t.Fatal("expected escaped quoted URI to succeed")
	}
	badQuotedURI := &http.Request{Header: http.Header{}}
	badQuotedURI.Header.Set("X-Custom-XFCC", "URI=\"spiffe://ok/caller\\\"")
	if p.Authenticate(context.Background(), badQuotedURI, cfgAny) {
		t.Fatal("expected dangling escape in URI value to fail")
	}
	emptyValue := &http.Request{Header: http.Header{}}
	emptyValue.Header.Set("X-Custom-XFCC", "URI=")
	if p.Authenticate(context.Background(), emptyValue, cfgAny) {
		t.Fatal("expected empty URI value to fail")
	}
	emptyKey := &http.Request{Header: http.Header{}}
	emptyKey.Header.Set("X-Custom-XFCC", "=spiffe://ok/caller")
	if p.Authenticate(context.Background(), emptyKey, cfgAny) {
		t.Fatal("expected empty key to fail")
	}
	emptyField := &http.Request{Header: http.Header{}}
	emptyField.Header.Set("X-Custom-XFCC", "URI=spiffe://ok/caller;;By=spiffe://proxy")
	if p.Authenticate(context.Background(), emptyField, cfgAny) {
		t.Fatal("expected empty field segment to fail")
	}
	if v, ok := decodeFieldValue("\""); ok || v != "" {
		t.Fatal("expected single-quote value to fail decoding")
	}
	if v, ok := decodeFieldValue("\"abc\\\""); ok || v != "" {
		t.Fatal("expected dangling escape inside quoted value to fail decoding")
	}
	values := []string{"URI=spiffe://ok/one", "URI=spiffe://ok/two"}
	if _, ok := extractCallerIdentityFromValues(values, cfgAnyTyped); ok {
		t.Fatal("accepted two identities on separate header lines")
	}

	cfgIgnoredOnly, err := p.ParseParams(map[string]interface{}{
		"allowed_uri_prefixes": []string{"spiffe://ok/"},
		"ignored_uris":         []string{"spiffe://ok/caller"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ignoredOnly := &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://ok/caller"}}}
	if p.Authenticate(context.Background(), ignoredOnly, cfgIgnoredOnly) {
		t.Fatal("expected ignored-only identities to fail")
	}

	cfgNoAllow, err := p.ParseParams(map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), &http.Request{Header: http.Header{"X-Forwarded-Client-Cert": []string{"URI=spiffe://ok/caller"}}}, cfgNoAllow) {
		t.Fatal("expected no allow-lists to fail closed")
	}
}

func TestEnvoyXFCCInvalidIdentity(t *testing.T) {
	p := EnvoyXFCCAuth{}
	for _, m := range []map[string]any{
		{"header": "Bad Header"}, {"allowed_uri_prefixes": []string{""}}, {"allowed_uri_prefixes": []string{"*"}},
		{"allowed_uri_prefixes": []string{"spiffe://"}}, {"allowed_uri_prefixes": []string{"spiffe://example"}},
		{"allowed_uri_prefixes": []string{"spiffe://example/ns/team"}}, {"allowed_uri_prefixes": []string{"spiffe://example/ns/../"}},
		{"allowed_uris": []string{"spiffe://example/a/../id"}}, {"ignored_uris": []string{"spiffe://example/a/./id"}},
		{"allowed_uris": []string{"bogus"}}, {"ignored_uris": []string{"spiffe://user@foo"}},
	} {
		if _, err := p.ParseParams(m); err == nil {
			t.Fatalf("accepted %v", m)
		}
	}
	cfg, err := p.ParseParams(map[string]any{"allowed_uri_prefixes": []string{"spiffe://example/"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"URI=spiffe://user@other", "URI=spiffe://", "URI=spiffe://example/%zz", "URI=spiffe://example/\xff", `{"URI":"spiffe://example/a\u0000b"}`, `{"URI":"spiffe://example/a?role=admin"}`, `{"URI":"spiffe://example/with spaces"}`} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-Client-Cert", value)
		if p.Authenticate(t.Context(), r, cfg) {
			t.Fatalf("accepted invalid URI %q", value)
		}
	}
}

func TestEnvoyXFCCURISets(t *testing.T) {
	p := EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]any{
		"allowed_uris": []string{"spiffe://ok/caller"},
		"ignored_uris": []string{"spiffe://ok/proxy", "spiffe://ok/gateway"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		values []string
		want   bool
	}{
		{[]string{`URI=spiffe://ok/proxy;URI=spiffe://ok/caller;By=spiffe://ok/gateway`}, true},
		{[]string{`[{"by":["spiffe://ok/proxy"],"uri":["spiffe://ok/caller","spiffe://ok/gateway"]}]`}, true},
		{[]string{`[{"uri":[]},{"uri":["spiffe://ok/proxy","spiffe://ok/gateway"]}]`, `{"uri":"spiffe://ok/caller"}`}, true},
		{[]string{`By="proxy;cert,name";URI=spiffe://ok/proxy;URI=spiffe://ok/gateway`, `URI=spiffe://ok/caller`}, true},
		{[]string{`{"cert":{"key":["\ud83d\ude80"]},"u\u0072i":["spiffe://ok/caller"]}`}, true},
		{[]string{`{"uri":["spiffe://ok/caller","spiffe://ok/other"]}`}, false},
		{[]string{`{"uri":["spiffe://ok/caller","spiffe://ok/caller"]}`}, false},
		{[]string{`{"uri":["spiffe://ok/caller",null]}`}, false},
		{[]string{`{"uri":[],"URI":["spiffe://ok/caller"]}`}, false},
		{[]string{`URI=spiffe://ok/caller;URI=spiffe://ok/other`}, false},
		{[]string{`URI=spiffe://ok/caller;URI=`}, false},
		{[]string{`URI=spiffe://ok/proxy;URI=spiffe://ok/gateway`}, false},
		{[]string{`By="proxy`, `URI=spiffe://other/hidden";URI=spiffe://ok/caller`}, false},
		{[]string{`By=proxy";URI=spiffe://other/hidden";URI=spiffe://ok/caller`}, false},
		{[]string{`Subject="CN=proxy"junk;URI=spiffe://ok/caller`}, false},
		{[]string{`Subject="CN=proxy"";URI=spiffe://other/hidden";URI=spiffe://ok/caller`}, false},
		{[]string{`Subject= "CN=\"proxy\",role=edge" ;URI=spiffe://ok/caller`}, true},
		{[]string{`{"uri":"spiffe://ok/caller","chain":["\ud800"]}`}, false},
	} {
		got, ok := extractCallerIdentityFromValues(tc.values, cfg.(*inParams))
		if ok != tc.want || ok && got != "spiffe://ok/caller" || !ok && got != "" {
			t.Errorf("values %q returned %q %t", tc.values, got, ok)
		}
	}
}

func BenchmarkXFCCAuthentication(b *testing.B) {
	p := &EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]any{
		"allowed_uri_prefixes": []string{"spiffe://cluster.local/ns/team/"},
		"ignored_uris":         []string{"spiffe://cluster.local/ns/gateway/sa/envoy"},
	})
	if err != nil {
		b.Fatal(err)
	}
	for _, sample := range []struct{ name, value string }{
		{"chain", `[{"cert":"` + strings.Repeat("A", 4096) + `","chain":["` + strings.Repeat("B", 8192) + `"],"uri":["spiffe://cluster.local/ns/team/sa/api"]}]`},
		{"text", "By=spiffe://lb;URI=spiffe://cluster.local/ns/gateway/sa/envoy,By=spiffe://gw;URI=spiffe://cluster.local/ns/team/sa/api"},
		{"json", `[{"By":"spiffe://lb","URI":"spiffe://cluster.local/ns/gateway/sa/envoy"},{"By":"spiffe://gw","URI":["spiffe://cluster.local/ns/team/sa/api"]}]`},
	} {
		b.Run(sample.name, func(b *testing.B) {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("X-Forwarded-Client-Cert", sample.value)
			for b.Loop() {
				id, ok := authplugins.AuthenticateRequest(p, r, cfg)
				if !ok || id != "spiffe://cluster.local/ns/team/sa/api" {
					b.Fatal("incorrect identity")
				}
			}
		})
	}
}

func TestEnvoyXFCCPrefixBoundary(t *testing.T) {
	p := &EnvoyXFCCAuth{}
	cfg, err := p.ParseParams(map[string]any{"allowed_uri_prefixes": []string{"spiffe://example/ns/team/"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{
		"spiffe://example/ns/team/svc", "spiffe://example.other/ns/team/svc", "spiffe://example/ns/teamX/svc",
		"spiffe://example/ns/team/../ops", "spiffe://example/ns/team//svc", "spiffe://example/ns/team/%2fsvc",
	} {
		for _, header := range []string{"URI=" + id, `[{"URI":["` + id + `"]}]`} {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("X-Forwarded-Client-Cert", header)
			got, ok := authplugins.AuthenticateRequest(p, r, cfg)
			want := id == "spiffe://example/ns/team/svc"
			if ok != want || ok && got != id || !ok && got != "" {
				t.Errorf("header %q returned %q, %t", header, got, ok)
			}
		}
	}
}
