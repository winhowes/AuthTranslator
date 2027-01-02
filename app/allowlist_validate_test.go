package main

import (
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins"
)

func TestValidateAllowlistEntriesDuplicateIntegration(t *testing.T) {
	entries := []AllowlistEntry{{Integration: "a", Callers: []CallerConfig{}}, {Integration: "a", Callers: []CallerConfig{}}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for duplicate integration")
	}
}

func TestValidateAllowlistEntriesUnknownCapability(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "slack",
		Callers:     []CallerConfig{{ID: "c", Capabilities: []integrationplugins.CapabilityConfig{{Name: "bogus"}}}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for unknown capability")
	}
}

func TestValidateAllowlistEntriesInvalidRule(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{}}}}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for empty methods")
	}
}

func TestValidateAllowlistEntriesDuplicateCaller(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "a"}, {ID: "a"}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for duplicate caller")
	}
}

func TestValidateAllowlistEntriesMissingIntegration(t *testing.T) {
	entries := []AllowlistEntry{{Integration: ""}}
	_, err := compileAllowlists(entries)
	if err == nil || !strings.Contains(err.Error(), "missing integration") {
		t.Fatalf("expected missing integration error, got %v", err)
	}
}

func TestValidateAllowlistEntriesNoRulesOrCapabilities(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c"}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for caller with no rules or capabilities")
	}
}

func TestValidateAllowlistEntriesMissingPath(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: " ", Methods: map[string]RequestConstraint{"GET": {}}}}}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestValidateAllowlistEntriesWhitespaceMethod(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{"  ": {}}}}}},
	}}
	_, err := compileAllowlists(entries)
	if err == nil || !strings.Contains(err.Error(), "invalid method") {
		t.Fatalf("expected invalid method error, got %v", err)
	}
}

func TestValidateAllowlistEntriesMethodCaseIgnored(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{"get": {}}}}}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowlistEntriesMethodWhitespaceTrimmed(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{" get ": {}}}}}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowlistEntriesMethodWhitespaceDuplicate(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers: []CallerConfig{{
			ID: "c",
			Rules: []CallRule{{
				Path:    "/x",
				Methods: map[string]RequestConstraint{"GET": {}, " get ": {}},
			}},
		}},
	}}
	_, err := compileAllowlists(entries)
	if err == nil || !strings.Contains(err.Error(), "duplicate rule") {
		t.Fatalf("expected duplicate rule error, got %v", err)
	}
}

func TestValidateAllowlistEntriesCapabilityParamErrors(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "slack",
		Callers: []CallerConfig{{
			ID: "c",
			Capabilities: []integrationplugins.CapabilityConfig{{
				Name:   "post_as",
				Params: map[string]interface{}{"username": "u", "extra": "bad"},
			}},
		}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for unknown capability param")
	}

	entries = []AllowlistEntry{{
		Integration: "slack",
		Callers: []CallerConfig{{
			ID: "c",
			Capabilities: []integrationplugins.CapabilityConfig{{
				Name:   "post_as",
				Params: map[string]interface{}{"username": ""},
			}},
		}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for invalid capability params")
	}
}

func TestValidateAllowlistEntriesDuplicateRule(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers: []CallerConfig{{
			ID: "c",
			Rules: []CallRule{
				{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}},
				{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}},
			},
		}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for duplicate rule")
	}
}

func TestValidateAllowlistEntriesAllowsSameRouteDifferentConstraints(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers: []CallerConfig{{
			ID: "c",
			Rules: []CallRule{
				{Path: "/x", Methods: map[string]RequestConstraint{"POST": {Body: map[string]interface{}{"channel": "c1"}}}},
				{Path: "/x", Methods: map[string]RequestConstraint{"POST": {Body: map[string]interface{}{"channel": "c2"}}}},
			},
		}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected error for distinct constraints: %v", err)
	}
}

func TestValidateAllowlistEntriesAllowsComposableCapabilities(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "slack",
		Callers: []CallerConfig{{
			ID: "c",
			Capabilities: []integrationplugins.CapabilityConfig{{
				Name:   "post_channels",
				Params: map[string]interface{}{"channels": []interface{}{"c1", "c2"}},
			}},
		}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected slack capability error: %v", err)
	}

	entries = []AllowlistEntry{{
		Integration: "monday",
		Callers: []CallerConfig{{
			ID: "c",
			Capabilities: []integrationplugins.CapabilityConfig{
				{Name: "create_item", Params: map[string]any{"query": "mutation create_item { create }"}},
				{Name: "update_status", Params: map[string]any{"query": "mutation update_status { update }"}},
			},
		}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected monday capability error: %v", err)
	}
}

func TestValidateAllowlistEntriesDuplicateNormalizedPath(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers: []CallerConfig{{
			ID: "c",
			Rules: []CallRule{
				{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}},
				{Path: "x/", Methods: map[string]RequestConstraint{"GET": {}}},
			},
		}},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for duplicate rule with equivalent paths")
	}
}

func TestValidateAllowlistEntriesDuplicateWildcardCaller(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers: []CallerConfig{
			{ID: "*", Rules: []CallRule{{Path: "/a", Methods: map[string]RequestConstraint{"GET": {}}}}},
			{ID: "", Rules: []CallRule{{Path: "/b", Methods: map[string]RequestConstraint{"POST": {}}}}},
		},
	}}
	if _, err := compileAllowlists(entries); err == nil {
		t.Fatal("expected error for duplicate caller id")
	}
}

func TestValidateAllowlistEntriesDoesNotModifyInput(t *testing.T) {
	// snapshot existing registry and restore after test
	orig := make(map[string]map[string]integrationplugins.CapabilitySpec)
	for integ, caps := range integrationplugins.AllCapabilities() {
		m := make(map[string]integrationplugins.CapabilitySpec, len(caps))
		for name, spec := range caps {
			m[name] = spec
		}
		orig[integ] = m
	}
	t.Cleanup(func() {
		reg := integrationplugins.AllCapabilities()
		for k := range reg {
			delete(reg, k)
		}
		for k, v := range orig {
			reg[k] = v
		}
	})

	integrationplugins.RegisterCapability("copytest", "cap", integrationplugins.CapabilitySpec{
		Generate: func(map[string]interface{}) ([]integrationplugins.CallRule, error) {
			return []integrationplugins.CallRule{{Path: "/x", Methods: map[string]integrationplugins.RequestConstraint{"GET": {}}}}, nil
		},
	})
	original := []AllowlistEntry{{
		Integration: "copytest",
		Callers:     []CallerConfig{{ID: "c", Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}}}},
	}}

	// Make a deep copy to detect modifications
	b, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("json marshal: %v", err)
	}
	var entries []AllowlistEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}

	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(entries, original) {
		t.Fatalf("input modified: %#v", entries)
	}
}

func TestValidateAllowlistEntriesGlobalCapability(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "slack",
		Callers: []CallerConfig{{
			ID: "c",
			Capabilities: []integrationplugins.CapabilityConfig{{
				Name: integrationplugins.DangerouslyAllowFullAccess,
			}},
		}},
	}}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowlistEntriesCapabilityWithoutGenerator(t *testing.T) {
	orig := make(map[string]map[string]integrationplugins.CapabilitySpec)
	for integ, caps := range integrationplugins.AllCapabilities() {
		m := make(map[string]integrationplugins.CapabilitySpec, len(caps))
		for name, spec := range caps {
			m[name] = spec
		}
		orig[integ] = m
	}
	t.Cleanup(func() {
		reg := integrationplugins.AllCapabilities()
		for k := range reg {
			delete(reg, k)
		}
		for k, v := range orig {
			reg[k] = v
		}
	})

	integrationplugins.RegisterCapability("nogenerator", "cap", integrationplugins.CapabilitySpec{})
	entries := []AllowlistEntry{{
		Integration: "nogenerator",
		Callers: []CallerConfig{{
			ID:           "c",
			Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}},
		}},
	}}
	_, err := compileAllowlists(entries)
	if err == nil || !strings.Contains(err.Error(), "has no rule generator") {
		t.Fatalf("expected no rule generator error, got %v", err)
	}
}

func TestCompiledCallerOwnsMethodMap(t *testing.T) {
	raw := map[string]RequestConstraint{"   ": {}, " get ": {}}
	rules := []CallRule{{Path: "/x", Methods: raw}}
	compiled, err := compileRules("c", rules, true)
	if err != nil || len(compiled) != 1 || len(compiled[0].Methods) != 1 {
		t.Fatal("unexpected compiled caller", err)
	}
	if len(raw) != 2 || len(rules[0].Segments) != 0 {
		t.Fatal("changed the original rule")
	}
	clear(raw)
	if _, ok := compiled[0].Methods["GET"]; !ok {
		t.Fatal("expected independent normalized method")
	}
}

func TestMalformedInMemoryCapabilityFailsClosed(t *testing.T) {
	const name = "invalid-capability"
	if err := SetAllowlist(name, []CallerConfig{{ID: "alice", Rules: []CallRule{}}}); err != nil {
		t.Fatal(err)
	}
	c := CallerConfig{Capabilities: []integrationplugins.CapabilityConfig{{Name: "unknown"}}}
	if err := SetAllowlist(name, []CallerConfig{c}); err == nil {
		t.Fatal("accepted an invalid capability")
	}
	if got := GetAllowlist(name); len(got) != 1 || got[0].ID != "alice" {
		t.Fatal("invalid capability replaced the active grants")
	}
}

func TestValidateAllowlistRejectsAmbiguousEntries(t *testing.T) {
	for _, e := range []AllowlistEntry{
		{Integration: "test"},
		{Integration: "test ", Callers: []CallerConfig{}},
		{Integration: "test", Callers: []CallerConfig{{Rules: []CallRule{{
			Path: "/", Methods: map[string]RequestConstraint{
				"get":   {},
				" GET ": {Query: map[string][]string{"q": {"value"}}},
			},
		}}}}},
	} {
		if _, err := compileAllowlists([]AllowlistEntry{e}); err == nil {
			t.Fatalf("accepted ambiguous policy %+v", e)
		}
	}
}

func TestPolicySyntaxSharedByAllowlistsAndDenylists(t *testing.T) {
	for _, tc := range []struct {
		id, method string
		headers    map[string][]string
	}{
		{" Alice", "GET", nil}, {"*", "BAD METHOD", nil},
		{"*", "GET", map[string][]string{"bad name": {"x"}}},
		{"*", "GET", map[string][]string{"X-Test": {"x"}, "x-test": {"y"}}},
		{"*", "GET", map[string][]string{"X-Test": {"a\r\nb"}}},
	} {
		rules := []CallRule{{Path: "/", Methods: map[string]RequestConstraint{tc.method: {Headers: tc.headers}}}}
		if _, err := buildAllowlist("valid", []CallerConfig{{ID: tc.id, Rules: rules}}); err == nil {
			t.Errorf("accepted %+v in allowlist", tc)
		}
		if _, err := buildDenylist("valid", []DenylistCaller{{ID: tc.id, Rules: rules}}); err == nil {
			t.Errorf("accepted %+v in denylist", tc)
		}
	}
}

func TestCapabilityResourceChecks(t *testing.T) {
	for _, tc := range []struct {
		name, grant, param string
		value              any
	}{
		{"github", "create_issue", "repo", "org/*"},
		{"ghe", "comment", "repo", "../example"},
		{"gitlab", "update_issue", "project", "**"},
		{"slack", "post_channels", "channels", []any{"C1", []any{}}},
	} {
		cap := integrationplugins.CapabilityConfig{Name: tc.grant, Params: map[string]any{tc.param: tc.value}}
		entry := AllowlistEntry{Integration: tc.name, Callers: []CallerConfig{{ID: "test", Capabilities: []integrationplugins.CapabilityConfig{cap}}}}
		if _, err := compileAllowlists([]AllowlistEntry{entry}); err == nil {
			t.Errorf("accepted an ambiguous %s scope", tc.name)
		}
	}
}

func TestQualifiedServiceCapability(t *testing.T) {
	cap := integrationplugins.CapabilityConfig{Name: "slack.post_channels", Params: map[string]any{"channels": []any{"C123"}}}
	caller := CallerConfig{ID: "worker", Capabilities: []integrationplugins.CapabilityConfig{cap}}
	entries := []AllowlistEntry{{Integration: "slack-prod", Callers: []CallerConfig{caller}}}
	policy, err := compileAllowlists(entries)
	if err != nil {
		t.Fatal(err)
	}
	rules := policy["slack-prod"].named["worker"].Rules
	if len(policy) != 1 || len(rules) != 1 || rules[0].Path != "/api/chat.postMessage" || rules[0].Methods["POST"].Body["channel"] != "C123" {
		t.Fatalf("unexpected grant %+v", policy)
	}
	for _, grant := range []string{"post_channels", "slack.missing", "unknown.post_channels", "slack." + integrationplugins.DangerouslyAllowFullAccess} {
		caller.Capabilities[0].Name = grant
		if _, err := compileAllowlists(entries); err == nil {
			t.Errorf("unexpected grant %q", grant)
		}
	}
}

func BenchmarkCompileRouteConstraints(b *testing.B) {
	for _, tc := range []struct {
		name   string
		count  int
		repeat bool
	}{
		{"small", 2, true},
		{"alternatives-64", 64, true},
		{"alternatives-512", 512, true},
		{"distinct-512", 512, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rules := make([]CallRule, tc.count)
			for i := range rules {
				id := strconv.Itoa(i)
				path := "/v1/events"
				if !tc.repeat {
					path += "/" + id
				}
				rules[i] = CallRule{Path: path, Methods: map[string]RequestConstraint{"POST": {Body: map[string]any{"account": id, "scope": "read"}}}}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := compileRules("worker", rules, false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestManyAlternativesPerRoute(t *testing.T) {
	nested := func(id any) RequestConstraint {
		return RequestConstraint{Body: map[string]any{"user": map[string]any{"id": id, "roles": []any{"admin", "viewer"}}}}
	}
	channel := make(chan int)
	for _, tc := range []struct {
		name      string
		a, b      RequestConstraint
		duplicate bool
	}{
		{"nested", nested("a"), nested("a"), true},
		{"signed zero", nested(math.Copysign(0, -1)), nested(float64(0)), true},
		{"precision", nested(json.Number("9007199254740992")), nested(json.Number("9007199254740993")), false},
		{"numeric types", nested(42), nested(json.Number("42")), false},
		{"graphql", RequestConstraint{GraphQL: true}, RequestConstraint{}, false},
		{"non-JSON", nested(channel), nested(channel), true},
		{"different non-JSON", nested(channel), nested(make(chan int)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := []CallRule{{Path: "/orders", Methods: map[string]RequestConstraint{"POST": tc.a}}}
			for i := range 10 {
				rules = append(rules, CallRule{Path: "/orders", Methods: map[string]RequestConstraint{"POST": nested(i)}})
			}
			rules = append(rules, CallRule{Path: "/orders/", Methods: map[string]RequestConstraint{" post ": tc.b}})
			_, err := compileRules("worker", rules, false)
			if (err != nil) != tc.duplicate || err != nil && !strings.Contains(err.Error(), "duplicate rule") {
				t.Fatalf("duplicate = %t, got %v", tc.duplicate, err)
			}
		})
	}
}

func FuzzRuleAlternatives(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 9})
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Add([]byte{3, 3})
	f.Fuzz(func(t *testing.T, ids []byte) {
		ids = ids[:min(64, len(ids))]
		rules := make([]CallRule, 0, len(ids))
		var seen []RequestConstraint
		duplicate := false
		for _, id := range ids {
			v := strconv.Itoa(int(id / 2))
			c := RequestConstraint{
				Headers: map[string][]string{"X-Region": {"us", "ca"}},
				Query:   map[string][]string{"scope": {"read"}},
				Body:    map[string]any{"ids": []any{json.Number(v)}, "archived": false},
				GraphQL: id%2 == 1,
			}
			if hasMatchingConstraint(seen, c) {
				duplicate = true
			}
			seen = append(seen, c)
			rules = append(rules, CallRule{Path: "/list", Methods: map[string]RequestConstraint{"GET": c}})
		}
		if _, err := compileRules("reader", rules, false); (err != nil) != duplicate {
			t.Fatalf("duplicate = %t, got %v", duplicate, err)
		}
	})
}

func TestBothPoliciesRejectInvalidPatterns(t *testing.T) {
	const secret = "private-value["
	rule := func(c RequestConstraint) CallRule {
		return CallRule{Path: "/", Methods: map[string]RequestConstraint{"POST": c}}
	}
	with := func(c RequestConstraint) []CallerConfig {
		return []CallerConfig{{Rules: []CallRule{rule(c)}}}
	}
	for _, tc := range []struct {
		name    string
		callers []CallerConfig
	}{
		{"id_regex", []CallerConfig{{IDRegex: secret, Rules: []CallRule{}}}},
		{"both IDs", []CallerConfig{{ID: "literal", IDRegex: "group", Rules: []CallRule{}}}},
		{"duplicate group", []CallerConfig{{IDRegex: "group", Rules: []CallRule{}}, {IDRegex: "group", Rules: []CallRule{}}}},
		{"both paths", []CallerConfig{{Rules: []CallRule{{Path: "/", PathRegex: ".*", Methods: rule(RequestConstraint{}).Methods}}}}},
		{"path_regex", []CallerConfig{{Rules: []CallRule{{PathRegex: secret, Methods: rule(RequestConstraint{}).Methods}}}}},
		{"duplicate regex", []CallerConfig{{Rules: []CallRule{{PathRegex: ".*", Methods: rule(RequestConstraint{}).Methods}, {PathRegex: ".*", Methods: rule(RequestConstraint{}).Methods}}}}},
		{"headers_regex", with(RequestConstraint{HeadersRegex: map[string]string{"X-Test": secret}})},
		{"invalid header", with(RequestConstraint{HeadersRegex: map[string]string{"Invalid header": "yes"}})},
		{"duplicate header", with(RequestConstraint{HeadersRegex: map[string]string{"x-team": "x", "X-Team": "y"}})},
		{"query_regex", with(RequestConstraint{QueryRegex: map[string]string{"team": secret}})},
		{"body_regex", with(RequestConstraint{BodyRegex: map[string]any{"team": map[string]any{"role": []any{secret}}}})},
		{"non-string", with(RequestConstraint{BodyRegex: map[string]any{"team": 123}})},
		{"null", with(RequestConstraint{BodyRegex: map[string]any{"team": nil}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocked := make([]DenylistCaller, len(tc.callers))
			for i, c := range tc.callers {
				blocked[i] = DenylistCaller{ID: c.ID, IDRegex: c.IDRegex, Rules: c.Rules}
			}
			_, a := buildAllowlist("demo", tc.callers)
			_, d := buildDenylist("demo", blocked)
			for _, err := range []error{a, d} {
				if err == nil || strings.Contains(err.Error(), secret) {
					t.Errorf("expected a redacted validation error, got %v", err)
				}
			}
		})
	}
}

func TestRegexAndLiteralRulesAreDistinct(t *testing.T) {
	methods := map[string]RequestConstraint{"GET": {}}
	_, err := buildAllowlist("demo", []CallerConfig{
		{ID: "group.*", Rules: []CallRule{
			{Path: "jobs.*", Methods: methods},
			{PathRegex: "jobs.*", Methods: methods},
			{PathRegex: "jobs.*/", Methods: methods},
		}},
		{IDRegex: "group.*", Rules: []CallRule{}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRegexCapabilitySelector(t *testing.T) {
	grant := integrationplugins.CapabilityConfig{Name: "slack.post_channels", Params: map[string]any{"channels": []any{"C123"}}}
	p, err := buildAllowlist("slack-prod", []CallerConfig{{IDRegex: "bot-[a-z]+", Capabilities: []integrationplugins.CapabilityConfig{grant}}})
	if err != nil {
		t.Fatal(err)
	}
	check := requestCheck{}
	if cons, ok, _ := check.allowed(p, "bot-green", "/api/chat.postMessage", "POST"); !ok || cons.Body["channel"] != "C123" {
		t.Fatal("missing generated group constraint")
	}
	if _, ok, _ := check.allowed(p, "bot-123", "/api/chat.postMessage", "POST"); ok {
		t.Fatal("a non-matching caller got the generated grant")
	}
}
