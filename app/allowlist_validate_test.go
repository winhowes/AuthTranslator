package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins"
)

func TestValidateAllowlistEntriesDuplicateIntegration(t *testing.T) {
	entries := []AllowlistEntry{{Integration: "a", Callers: []CallerConfig{}}, {Integration: "a", Callers: []CallerConfig{}}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for duplicate integration")
	}
}

func TestValidateAllowlistEntriesUnknownCapability(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "slack",
		Callers:     []CallerConfig{{ID: "c", Capabilities: []integrationplugins.CapabilityConfig{{Name: "bogus"}}}},
	}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for unknown capability")
	}
}

func TestValidateAllowlistEntriesInvalidRule(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{}}}}},
	}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for empty methods")
	}
}

func TestValidateAllowlistEntriesDuplicateCaller(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "a"}, {ID: "a"}},
	}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for duplicate caller")
	}
}

func TestValidateAllowlistEntriesMissingIntegration(t *testing.T) {
	entries := []AllowlistEntry{{Integration: ""}}
	err := validateAllowlistEntries(entries)
	if err == nil || !strings.Contains(err.Error(), "missing integration") {
		t.Fatalf("expected missing integration error, got %v", err)
	}
}

func TestValidateAllowlistEntriesNoRulesOrCapabilities(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c"}},
	}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for caller with no rules or capabilities")
	}
}

func TestValidateAllowlistEntriesMissingPath(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: " ", Methods: map[string]RequestConstraint{"GET": {}}}}}},
	}}
	if err := validateAllowlistEntries(entries); err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestValidateAllowlistEntriesWhitespaceMethod(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{"  ": {}}}}}},
	}}
	err := validateAllowlistEntries(entries)
	if err == nil || !strings.Contains(err.Error(), "invalid method") {
		t.Fatalf("expected invalid method error, got %v", err)
	}
}

func TestValidateAllowlistEntriesMethodCaseIgnored(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{"get": {}}}}}},
	}}
	if err := validateAllowlistEntries(entries); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowlistEntriesMethodWhitespaceTrimmed(t *testing.T) {
	entries := []AllowlistEntry{{
		Integration: "test",
		Callers:     []CallerConfig{{ID: "c", Rules: []CallRule{{Path: "/x", Methods: map[string]RequestConstraint{" get ": {}}}}}},
	}}
	if err := validateAllowlistEntries(entries); err != nil {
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
	err := validateAllowlistEntries(entries)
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
	if err := validateAllowlistEntries(entries); err == nil {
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
	if err := validateAllowlistEntries(entries); err == nil {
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
	if err := validateAllowlistEntries(entries); err == nil {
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
	if err := validateAllowlistEntries(entries); err != nil {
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
	if err := validateAllowlistEntries(entries); err != nil {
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
	if err := validateAllowlistEntries(entries); err != nil {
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
	if err := validateAllowlistEntries(entries); err == nil {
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
	if err := validateAllowlistEntries(entries); err == nil {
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

	if err := validateAllowlistEntries(entries); err != nil {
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
	if err := validateAllowlistEntries(entries); err != nil {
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
	err := validateAllowlistEntries(entries)
	if err == nil || !strings.Contains(err.Error(), "has no rule generator") {
		t.Fatalf("expected no rule generator error, got %v", err)
	}
}

func TestCopyAllowlistCallersSkipsEmptyMethod(t *testing.T) {
	callers := []CallerConfig{{
		ID: "c",
		Rules: []CallRule{{
			Path: "/x",
			Methods: map[string]RequestConstraint{
				"   ":   {},
				" get ": {},
			},
		}},
		Capabilities: []integrationplugins.CapabilityConfig{{Name: "cap"}},
	}}

	copyCallers := copyAllowlistCallers(callers)
	if len(copyCallers) != 1 || len(copyCallers[0].Rules) != 1 {
		t.Fatalf("unexpected copy structure: %#v", copyCallers)
	}

	methods := copyCallers[0].Rules[0].Methods
	if len(methods) != 1 {
		t.Fatalf("expected only non-empty method retained, got %#v", methods)
	}
	if _, ok := methods["GET"]; !ok {
		t.Fatalf("expected GET method to remain after trimming, got %#v", methods)
	}

	if len(copyCallers[0].Capabilities) != 1 || copyCallers[0].Capabilities[0].Name != "cap" {
		t.Fatalf("expected capabilities to be copied: %#v", copyCallers[0].Capabilities)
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
		if err := validateAllowlistEntries([]AllowlistEntry{e}); err == nil {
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
		if err := validateAllowlistEntry("valid", []CallerConfig{{ID: tc.id, Rules: rules}}); err == nil {
			t.Errorf("accepted %+v in allowlist", tc)
		}
		if err := validateDenylistCallers("valid", []DenylistCaller{{ID: tc.id, Rules: rules}}); err == nil {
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
		if err := validateAllowlistEntries([]AllowlistEntry{entry}); err == nil {
			t.Errorf("accepted an ambiguous %s scope", tc.name)
		}
	}
}
