package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"

	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/basic"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/google_oidc"
	_ "github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestAllowlist(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	t.Setenv("TOK", "secret")
	integ := Integration{
		Name:         "allowlist",
		Destination:  backend.URL,
		InRateLimit:  10,
		OutRateLimit: 10,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth"}}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	if err := SetAllowlist("allowlist", []CallerConfig{
		{ID: "*", Rules: []CallRule{{Path: "/allowed", Methods: map[string]RequestConstraint{"GET": {}}}}},
	}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
	})

	req := httptest.NewRequest(http.MethodGet, "http://allowlist/allowed", nil)
	req.Host = "allowlist"
	req.Header.Set("X-Auth", "secret")
	rr := httptest.NewRecorder()
	proxyHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://allowlist/forbidden", nil)
	req2.Host = "allowlist"
	req2.Header.Set("X-Auth", "secret")
	rr2 := httptest.NewRecorder()
	proxyHandler(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr2.Code)
	}
	if rr2.Header().Get("X-AT-Upstream-Error") != "false" {
		t.Fatal("missing auth error header")
	}
	if rr2.Header().Get("X-AT-Error-Reason") == "" {
		t.Fatal("missing X-AT-Error-Reason header")
	}
}

func TestFindConstraintExpandsCallerAndWildcardCapabilities(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	orig := integrationplugins.AllCapabilities()
	snapshot := map[string]map[string]integrationplugins.CapabilitySpec{}
	for integ, caps := range orig {
		snapshot[integ] = map[string]integrationplugins.CapabilitySpec{}
		for name, spec := range caps {
			snapshot[integ][name] = spec
		}
	}
	t.Cleanup(func() {
		reg := integrationplugins.AllCapabilities()
		for k := range reg {
			delete(reg, k)
		}
		for integ, caps := range snapshot {
			reg[integ] = caps
		}
	})

	integrationplugins.RegisterCapability("capboth", "cap", integrationplugins.CapabilitySpec{
		Generate: func(map[string]interface{}) ([]integrationplugins.CallRule, error) {
			return []integrationplugins.CallRule{{
				Path:    "/capability",
				Methods: map[string]integrationplugins.RequestConstraint{http.MethodGet: {}},
			}}, nil
		},
	})

	if err := SetAllowlist("capboth", []CallerConfig{
		{ID: "direct", Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}}},
		{ID: "*", Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}}},
	}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "capboth"}
	if _, ok := findConstraint(integ, "direct", "/capability", http.MethodGet); !ok {
		t.Fatal("expected capability expansion for specific caller")
	}
	if _, ok := findConstraint(integ, "other", "/capability", http.MethodGet); !ok {
		t.Fatal("expected capability expansion for wildcard caller")
	}
}

func TestFindConstraintUsesCompiledCapabilities(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	orig := integrationplugins.AllCapabilities()
	snapshot := map[string]map[string]integrationplugins.CapabilitySpec{}
	for integ, caps := range orig {
		snapshot[integ] = map[string]integrationplugins.CapabilitySpec{}
		for name, spec := range caps {
			snapshot[integ][name] = spec
		}
	}
	t.Cleanup(func() {
		reg := integrationplugins.AllCapabilities()
		for k := range reg {
			delete(reg, k)
		}
		for integ, caps := range snapshot {
			reg[integ] = caps
		}
	})

	calls := 0
	integrationplugins.RegisterCapability("lookup", "cap", integrationplugins.CapabilitySpec{
		Generate: func(map[string]interface{}) ([]integrationplugins.CallRule, error) {
			calls++
			return []integrationplugins.CallRule{{
				Path:    "/capability",
				Methods: map[string]integrationplugins.RequestConstraint{" get ": {}},
			}}, nil
		},
	})

	capabilities := []integrationplugins.CapabilityConfig{{Name: "cap"}}
	if err := SetAllowlist("lookup", []CallerConfig{{ID: "direct", Capabilities: capabilities}, {Capabilities: capabilities}}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("generated %d grants before lookup, want 2", calls)
	}

	integ := &Integration{Name: "lookup"}
	if _, ok := findConstraint(integ, "direct", "/capability", http.MethodGet); !ok {
		t.Fatal("expected capability expansion for caller during lookup")
	}
	if _, ok := findConstraint(integ, "other", "/capability", http.MethodGet); !ok {
		t.Fatal("expected capability expansion for wildcard during lookup")
	}
	if calls != 2 {
		t.Fatal("lookup regenerated capabilities")
	}
}

func TestSetAllowlistIndexing(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("idx", []CallerConfig{{ID: "id"}, {}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	allowlists.RLock()
	callers := allowlists.m["idx"]
	_, haveID := callers.named["id"]
	_, haveWildcard := callers.named["*"]
	allowlists.RUnlock()

	if !haveID || !haveWildcard {
		t.Fatalf("allowlist indexing failed: id=%v wildcard=%v", haveID, haveWildcard)
	}
}

func TestGetAllowlistCaseInsensitive(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("MiXeD", []CallerConfig{{ID: "caller"}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	got := GetAllowlist("MIXED")
	if len(got) != 1 || got[0].ID != "caller" {
		t.Fatalf("expected case-insensitive allowlist lookup, got %#v", got)
	}
}

func TestFindConstraintWildcard(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("fc", []CallerConfig{
		{ID: "abc", Rules: []CallRule{{Path: "/abc", Methods: map[string]RequestConstraint{"GET": {}}}}},
		{Rules: []CallRule{{Path: "/wild", Methods: map[string]RequestConstraint{"GET": {}}}}},
	}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "fc"}

	if _, ok := findConstraint(integ, "abc", "/abc", http.MethodGet); !ok {
		t.Fatal("expected specific constraint")
	}
	if _, ok := findConstraint(integ, "xyz", "/wild", http.MethodGet); !ok {
		t.Fatal("expected wildcard constraint")
	}
	if _, ok := findConstraint(integ, "abc", "/wild", http.MethodGet); ok {
		t.Fatal("unexpected wildcard fallback for configured caller")
	}
	if _, ok := findConstraint(integ, "xyz", "/none", http.MethodGet); ok {
		t.Fatal("unexpected match for unknown path")
	}
}

func TestFindConstraintWildcardFallbackSemantics(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("fc-fallback", []CallerConfig{
		{ID: "alice", Rules: []CallRule{{Path: "/alice-only", Methods: map[string]RequestConstraint{"GET": {}}}}},
		{ID: "*", Rules: []CallRule{{Path: "/wild-only", Methods: map[string]RequestConstraint{"GET": {}}}}},
	}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "fc-fallback"}

	// Explicit caller matches explicit rules.
	if _, ok := findConstraint(integ, "alice", "/alice-only", http.MethodGet); !ok {
		t.Fatal("expected explicit caller rule match")
	}
	// Explicit caller must not fall back to wildcard.
	if _, ok := findConstraint(integ, "alice", "/wild-only", http.MethodGet); ok {
		t.Fatal("unexpected wildcard fallback for explicit caller")
	}
	// Unknown caller should use wildcard fallback.
	if _, ok := findConstraint(integ, "bob", "/wild-only", http.MethodGet); !ok {
		t.Fatal("expected wildcard fallback for unknown caller")
	}
	// Anonymous caller should use wildcard fallback.
	if _, ok := findConstraint(integ, "*", "/wild-only", http.MethodGet); !ok {
		t.Fatal("expected wildcard fallback for anonymous caller")
	}
}

func TestSetAllowlistDuplicateCaller(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	err := SetAllowlist("dup", []CallerConfig{{ID: "a"}, {ID: "a"}})
	if err == nil {
		t.Fatal("expected error for duplicate caller id")
	}
}

func TestSetAllowlistDuplicateRule(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	callers := []CallerConfig{{
		ID: "a",
		Rules: []CallRule{
			{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}},
			{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}},
		},
	}}
	err := SetAllowlist("dup", callers)
	if err == nil {
		t.Fatal("expected error for duplicate rule")
	}
}

func TestFindMatchingConstraintTriesAlternateConstraints(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if _, ok, reason := findMatchingConstraint(&Integration{Name: "missing"}, "*", "/post", http.MethodPost, httptest.NewRequest(http.MethodPost, "http://missing/post", nil)); ok || reason != "" {
		t.Fatalf("expected missing allowlist to have no candidate, got ok=%v reason=%q", ok, reason)
	}

	if err := SetAllowlist("multi", []CallerConfig{{
		ID: "*",
		Rules: []CallRule{
			{Path: "/post", Methods: map[string]RequestConstraint{"POST": {Body: map[string]interface{}{"channel": "c1"}}}},
			{Path: "/post", Methods: map[string]RequestConstraint{"POST": {Body: map[string]interface{}{"channel": "c2"}}}},
		},
	}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "multi"}
	req := httptest.NewRequest(http.MethodPost, "http://multi/post", strings.NewReader(`{"channel":"c2"}`))
	req.Header.Set("Content-Type", "application/json")
	if _, ok, reason := findMatchingConstraint(integ, "*", "/post", http.MethodPost, req); !ok {
		t.Fatalf("expected second constraint to match, got reason %q", reason)
	}

	req = httptest.NewRequest(http.MethodPost, "http://multi/post", strings.NewReader(`{"channel":"c3"}`))
	req.Header.Set("Content-Type", "application/json")
	if _, ok, reason := findMatchingConstraint(integ, "*", "/post", http.MethodPost, req); ok || reason == "" {
		t.Fatalf("expected all constraints to fail with a reason, got ok=%v reason=%q", ok, reason)
	}
}

func TestSetAllowlistMethodNormalization(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("case", []CallerConfig{{ID: "*", Rules: []CallRule{{Path: "/ok", Methods: map[string]RequestConstraint{" get ": {}}}}}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "case"}
	if _, ok := findConstraint(integ, "*", "/ok", http.MethodGet); !ok {
		t.Fatal("expected match for uppercase method")
	}
}

func TestSetAllowlistSkipsEmptyMethod(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	if err := SetAllowlist("emptymethod", []CallerConfig{{
		ID: "*",
		Rules: []CallRule{{
			Path: "/skip-empty",
			Methods: map[string]RequestConstraint{
				"   ":           {},
				http.MethodPost: {},
			},
		}},
	}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	allowlists.RLock()
	callers := allowlists.m["emptymethod"]
	allowlists.RUnlock()

	rules := callers.named["*"].Rules
	if len(rules) != 1 {
		t.Fatalf("expected one rule, got %d", len(rules))
	}

	methods := rules[0].Methods
	constraint, ok := methods[http.MethodPost]
	if len(methods) != 1 || !ok {
		t.Fatalf("expected only POST constraint after skipping empty method, got: %#v", methods)
	}
	if !reflect.DeepEqual(constraint, RequestConstraint{}) {
		t.Fatalf("expected zero-value constraint for POST method, got: %#v", constraint)
	}
}

func TestMatchSegmentsDoubleStarFailure(t *testing.T) {
	if matchSegments([]string{"**", "a"}, []string{"b"}) {
		t.Fatal("expected pattern to fail to match path")
	}
}

func TestValidateRequestReasonQueryValueMismatch(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/?q=two", nil)
	constraint := RequestConstraint{Query: map[string][]string{"q": {"one"}}}
	if ok, reason := validateRequestReason(req, constraint); ok || reason == "" {
		t.Fatalf("expected query validation failure, got ok=%v reason=%q", ok, reason)
	}
}

func TestValidateRequestReasonFormMismatch(t *testing.T) {
	body := strings.NewReader("other=x")
	req := httptest.NewRequest(http.MethodPost, "http://example.com/", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	constraint := RequestConstraint{Body: map[string]interface{}{"field": "value"}}
	if ok, reason := validateRequestReason(req, constraint); ok || reason == "" {
		t.Fatalf("expected form validation failure, got ok=%v reason=%q", ok, reason)
	}
}

func TestConstraintFailureHeader(t *testing.T) {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	t.Setenv("TOK", "secret")
	integ := Integration{
		Name:         "consfail",
		Destination:  backend.URL,
		InRateLimit:  1,
		OutRateLimit: 1,
		IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]interface{}{"secrets": []string{"env:TOK"}, "header": "X-Auth"}}},
	}
	if err := AddIntegration(&integ); err != nil {
		t.Fatalf("failed to add integration: %v", err)
	}
	if err := SetAllowlist("consfail", []CallerConfig{
		{ID: "*", Rules: []CallRule{{Path: "/path", Methods: map[string]RequestConstraint{"GET": {Headers: map[string][]string{"X-Need": {"val"}}}}}}},
	}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}
	t.Cleanup(func() {
		integ.inLimiter.Stop()
		integ.outLimiter.Stop()
	})

	req := httptest.NewRequest(http.MethodGet, "http://consfail/path", nil)
	req.Host = "consfail"
	req.Header.Set("X-Auth", "secret")
	rr := httptest.NewRecorder()

	proxyHandler(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
	if val := rr.Header().Get("X-AT-Error-Reason"); val == "" {
		t.Fatal("missing X-AT-Error-Reason header")
	} else if val != "request constraints not met" {
		t.Fatalf("unexpected error header: %s", val)
	}
}

func TestFindConstraintCapability(t *testing.T) {
	allowlists.Lock()
	allowlists.m = make(policies)
	allowlists.Unlock()

	// save and restore capability registry
	orig := make(map[string]map[string]integrationplugins.CapabilitySpec)
	for integ, caps := range integrationplugins.AllCapabilities() {
		m := make(map[string]integrationplugins.CapabilitySpec, len(caps))
		for name, spec := range caps {
			m[name] = spec
		}
		orig[integ] = m
	}
	reg := integrationplugins.AllCapabilities()
	for k := range reg {
		delete(reg, k)
	}
	t.Cleanup(func() {
		reg := integrationplugins.AllCapabilities()
		for k := range reg {
			delete(reg, k)
		}
		for integ, caps := range orig {
			reg[integ] = caps
		}
	})

	integrationplugins.RegisterCapability("capfi", "cap", integrationplugins.CapabilitySpec{
		Generate: func(map[string]interface{}) ([]integrationplugins.CallRule, error) {
			return []integrationplugins.CallRule{{Path: "/c", Methods: map[string]integrationplugins.RequestConstraint{"GET": {}}}}, nil
		},
	})

	if err := SetAllowlist("capfi", []CallerConfig{{
		ID:           "id",
		Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}},
	}}); err != nil {
		t.Fatalf("failed to set allowlist: %v", err)
	}

	integ := &Integration{Name: "capfi"}
	if _, ok := findConstraint(integ, "id", "/c", http.MethodGet); !ok {
		t.Fatal("expected capability constraint match")
	}
}

func TestValidateRequestReasonJSONContentTypeCaseInsensitive(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://case/json", strings.NewReader(`{"foo":"bar"}`))
	req.Header.Set("Content-Type", "Application/JSON; charset=utf-8")
	cons := RequestConstraint{Body: map[string]interface{}{"foo": "bar"}}
	if ok, reason := validateRequestReason(req, cons); !ok {
		t.Fatalf("expected JSON constraint to pass regardless of content type case: %s", reason)
	}
}

func TestValidateRequestReasonFormContentTypeCaseInsensitive(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://case/form", strings.NewReader("foo=bar"))
	req.Header.Set("Content-Type", "Application/X-Www-Form-Urlencoded")
	cons := RequestConstraint{Body: map[string]interface{}{"foo": "bar"}}
	if ok, reason := validateRequestReason(req, cons); !ok {
		t.Fatalf("expected form constraint to pass regardless of content type case: %s", reason)
	}
}

func TestMatchValueNotOkBranches(t *testing.T) {
	if matchValue("not-a-map", map[string]interface{}{"a": 1}) {
		t.Fatal("expected map type mismatch to fail")
	}
	if matchValue(map[string]interface{}{"a": 1}, map[string]interface{}{"a": 1, "b": 2}) {
		t.Fatal("expected missing map key to fail")
	}
	if matchValue("not-an-array", []interface{}{"a"}) {
		t.Fatal("expected array type mismatch to fail")
	}
}

func TestMatchValueArrayRuleRejectsScalarValue(t *testing.T) {
	if matchValue("C123", []interface{}{"C123", "C456"}) {
		t.Fatal("expected scalar value to fail an array rule")
	}
}

func TestMatchValueReasonNotOkBranches(t *testing.T) {
	if ok, reason := matchValueReason("not-a-map", map[string]interface{}{"a": 1}, ""); ok {
		t.Fatalf("expected map type mismatch to fail, got reason: %s", reason)
	}
	if ok, reason := matchValueReason(map[string]interface{}{"a": 1}, map[string]interface{}{"a": 1, "b": 2}, ""); ok {
		t.Fatalf("expected missing field to fail, got reason: %s", reason)
	}
	if ok, reason := matchValueReason("not-an-array", []interface{}{"a"}, "items"); ok {
		t.Fatalf("expected array type mismatch to fail, got reason: %s", reason)
	}
	if ok, reason := matchValueReason([]interface{}{"x"}, []interface{}{"y"}, "items"); ok {
		t.Fatalf("expected missing array element to fail, got reason: %s", reason)
	}
	if ok, reason := matchValueReason(map[string]interface{}{"a": "b"}, map[string]interface{}{"a": "c"}, ""); ok {
		t.Fatalf("expected value mismatch to fail, got reason: %s", reason)
	}
}

func TestMatchFormReasonAndValidateRequestFailures(t *testing.T) {
	vals := url.Values{"foo": {"bar"}}
	if ok, reason := allowMode.matchFormReason(vals, map[string]interface{}{"foo": "baz"}); ok {
		t.Fatalf("expected form value mismatch to fail, got reason: %s", reason)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com", strings.NewReader("foo=bar"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Test", "wrong")
	cons := RequestConstraint{
		Headers: map[string][]string{"X-Test": {"expected"}},
		Body:    map[string]interface{}{"foo": "baz"},
	}
	if ok, reason := validateRequestReason(req, cons); ok {
		t.Fatalf("expected validateRequestReason to fail, got success with reason: %s", reason)
	}
}

// A request in progress must see the policies selected with its integration,
// even if authentication waits for a remote provider during a reload.
func TestRequestPolicySnapshot(t *testing.T) {
	const name = "policy-snapshot"
	if err := AddIntegration(&Integration{Name: name, Destination: "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(name) })
	cons := RequestConstraint{Query: map[string][]string{"env": {"prod"}}, Body: map[string]any{"channel": "one"}}
	rule := CallRule{Path: "/post", Methods: map[string]RequestConstraint{"POST": cons}}
	if err := SetAllowlist(name, []CallerConfig{{ID: "alice", Rules: []CallRule{rule}}}); err != nil {
		t.Fatal(err)
	}
	block := CallRule{Path: "/post", Methods: map[string]RequestConstraint{"POST": {Body: map[string]any{"channel": "blocked"}}}}
	if err := SetDenylist(name, []DenylistCaller{{Rules: []CallRule{block}}}); err != nil {
		t.Fatal(err)
	}
	cfg := configForRequest(strings.ToUpper(name))
	DeleteIntegration(name)
	if configForRequest(name).integration != nil {
		t.Fatal("stale integration")
	}
	r := httptest.NewRequest(http.MethodPost, "http://policy-snapshot/post?env=prod", strings.NewReader(`{"channel":"one"}`))
	r.Header.Set("Content-Type", "application/vnd.api+json; charset=utf-8")
	check := requestCheck{r: r}
	if denied, reason := check.denied(cfg.deny, "alice"); denied {
		t.Fatal(reason)
	}
	if !check.bodyRead || check.jsonBody["channel"] != "one" {
		t.Fatal("expected parsed JSON")
	}
	if _, ok, reason := check.allowed(cfg.allow, "alice", "/post", "post"); !ok {
		t.Fatalf("expected policy match: %s", reason)
	}
	if _, ok, _ := check.allowed(cfg.allow, "bob", "/post", "POST"); ok {
		t.Fatal("wrong caller allowed")
	}
}

// Setters take a snapshot. Getters must not expose that snapshot to edits.
func TestPolicyCopiesOwnNestedValues(t *testing.T) {
	const name = "policy-copies"
	t.Cleanup(func() { DeleteIntegration(name) })
	original := func() CallRule {
		return CallRule{
			Path: "/events",
			Methods: map[string]RequestConstraint{"POST": {
				Headers: map[string][]string{"X-Account": {"alice"}},
				Query:   map[string][]string{"region": {"eu", "us"}},
				Body:    map[string]any{"args": []any{map[string]any{"role": "reader"}, nil, []any{}}},
			}},
		}
	}
	edit := func(r CallRule) {
		c := r.Methods["POST"]
		c.Headers["X-Account"][0] = "bob"
		c.Query["region"][0] = "all"
		c.Body["args"].([]any)[0].(map[string]any)["role"] = "admin"
		c.Body["args"].([]any)[1] = "extra"
		delete(c.Body, "args")
		delete(c.Headers, "X-Account")
		delete(c.Query, "region")
		delete(r.Methods, "POST")
	}
	rules := []CallRule{original()}
	if err := SetAllowlist(name, []CallerConfig{{Rules: rules}}); err != nil {
		t.Fatal(err)
	}
	if err := SetDenylist(name, []DenylistCaller{{Rules: rules}}); err != nil {
		t.Fatal(err)
	}
	edit(rules[0])
	want := original()
	want.Segments = []string{"events"}
	for _, get := range []func() []CallRule{
		func() []CallRule { return GetAllowlist(name)[0].Rules },
		func() []CallRule { return GetDenylist(name)[0].Rules },
	} {
		got := get()
		if !reflect.DeepEqual(got[0], want) {
			t.Fatalf("setter kept input references: %#v", got[0])
		}
		edit(got[0])
		got[0].Path = "/other"
		got[0].Segments[0] = "other"
		if fresh := get()[0]; !reflect.DeepEqual(fresh, want) {
			t.Fatalf("getter exposed live references: %#v", fresh)
		}
	}
}

func TestNativePolicyBodies(t *testing.T) {
	const name = "policy-json"
	t.Cleanup(func() { DeleteIntegration(name) })
	for _, set := range []func([]CallRule) error{
		func(rules []CallRule) error { return SetAllowlist(name, []CallerConfig{{Rules: rules}}) },
		func(rules []CallRule) error { return SetDenylist(name, []DenylistCaller{{Rules: rules}}) },
	} {
		body := map[string]any{"items": []string{"read"}, "account": map[string]uint64{"id": 9007199254740993}}
		rules := []CallRule{{Path: "/jobs", Methods: map[string]RequestConstraint{"POST": {Body: body}}}}
		if err := set(rules); err != nil {
			t.Fatal(err)
		}
		body["items"].([]string)[0] = "write"
		body["account"].(map[string]uint64)["id"] = 1
		body["bad"] = "\xff"
		if err := set(rules); err == nil {
			t.Fatal("accepted invalid UTF-8")
		}
		delete(body, "bad")
		body["self"] = body
		if err := set(rules); err == nil {
			t.Fatal("accepted a cycle")
		}
		delete(body, "self")
		body["value"] = json.Number("1e2048")
		if err := set(rules); err == nil {
			t.Fatal("accepted an out-of-range number")
		}
	}
	for _, rules := range [][]CallRule{GetAllowlist(name)[0].Rules, GetDenylist(name)[0].Rules} {
		constraint := rules[0].Methods["POST"]
		for _, tc := range []struct {
			body  string
			match bool
		}{
			{`{"items":["read"],"account":{"id":9007199254740993}}`, true},
			{`{"items":["read"],"account":{"id":9007199254740992}}`, false},
			{`{"items":["write"],"account":{"id":1}}`, false},
		} {
			req := httptest.NewRequest("POST", "/jobs", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			if validateRequest(req, constraint) != tc.match {
				t.Errorf("incorrect match for %s", tc.body)
			}
		}
	}
}

func TestResponseGrants(t *testing.T) {
	const name = "assistant"
	t.Cleanup(func() { DeleteIntegration(name) })
	if err := SetAllowlist(name, []CallerConfig{
		{ID: "worker", Capabilities: []integrationplugins.CapabilityConfig{{Name: "openai.create_response", Params: map[string]any{"model": []any{"alpha", "beta"}}}}},
		{ID: "agent", Capabilities: []integrationplugins.CapabilityConfig{{Name: "openai.responses_websocket"}}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		caller, method, body string
		upgrade, allowed     bool
	}{
		{"worker", "POST", `{"model":"alpha","stream":true}`, false, true},
		{"worker", "POST", `{"model":"beta"}`, false, true},
		{"worker", "POST", `{"model":"gamma"}`, false, false},
		{"worker", "POST", `{"input":"missing model"}`, false, false},
		{"worker", "GET", "", true, false},
		{"agent", "POST", `{"model":"alpha"}`, false, false},
		{"agent", "GET", "", false, false},
		{"agent", "GET", "", true, true},
	} {
		r := httptest.NewRequest(tc.method, "/v1/responses", strings.NewReader(tc.body))
		if tc.upgrade {
			r.Header.Set("Upgrade", "websocket")
		}
		r.Header.Set("Content-Type", "application/json")
		_, allowed, reason := findMatchingConstraint(&Integration{Name: name}, tc.caller, r.URL.Path, r.Method, r)
		if allowed != tc.allowed {
			t.Errorf("grant %+v: %s", tc, reason)
		}
	}
}

func TestRegexSnapshotIndependence(t *testing.T) {
	const name = "regex-snapshot"
	if err := AddIntegration(&Integration{Name: name, Destination: "https://example.com"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DeleteIntegration(name) })
	original := func() []CallRule {
		return []CallRule{{PathRegex: "/job/.*", Methods: map[string]RequestConstraint{"POST": {
			HeadersRegex: map[string]string{"X-Region": "eu|us"},
			QueryRegex:   map[string]string{"zone": "eu|us"},
			BodyRegex:    map[string]any{"nested": map[string]any{"tags": []any{"a|b"}}},
		}}}}
	}
	rules := original()
	if err := SetAllowlist(name, []CallerConfig{{IDRegex: "worker-.*", Rules: rules}}); err != nil {
		t.Fatal(err)
	}
	if err := SetDenylist(name, []DenylistCaller{{IDRegex: "worker-.*", Rules: rules}}); err != nil {
		t.Fatal(err)
	}
	change := func(rules []CallRule) {
		rules[0].PathRegex = "bad"
		cons := rules[0].Methods["POST"]
		cons.HeadersRegex["X-Region"] = "bad"
		delete(cons.QueryRegex, "zone")
		cons.BodyRegex["nested"].(map[string]any)["tags"].([]any)[0] = "bad"
	}
	change(rules)
	for range 2 {
		allow, deny := GetAllowlist(name), GetDenylist(name)
		if allow[0].IDRegex != "worker-.*" || deny[0].IDRegex != "worker-.*" || allow[0].ID != "" || deny[0].ID != "" {
			t.Fatal("selector lost")
		}
		for _, snapshot := range [][]CallRule{allow[0].Rules, deny[0].Rules} {
			if !reflect.DeepEqual(snapshot, original()) {
				t.Fatalf("snapshot changed: %+v", snapshot)
			}
			change(snapshot)
		}
	}
	r := newRequest("POST", "/job/3?zone=us", "application/json", []byte(`{"nested":{"tags":["b"]}}`))
	r.Header.Set("X-Region", "eu")
	cfg := configForRequest(name)
	check := requestCheck{r: r}
	if _, ok, _ := check.allowed(cfg.allow, "worker-2", r.URL.Path, r.Method); !ok {
		t.Fatal("lost grant")
	}
	if ok, _ := check.denied(cfg.deny, "worker-2"); !ok {
		t.Fatal("lost denial")
	}
}

func TestInvalidRegexDoesNotMatch(t *testing.T) {
	c := RequestConstraint{QueryRegex: map[string]string{"foo": "["}}
	if ok, why := validateRequestReason(httptest.NewRequest("GET", "/", nil), c); ok || !strings.Contains(why, "query_regex") {
		t.Fatal("invalid pattern did not produce a query diagnostic", why)
	}
}
