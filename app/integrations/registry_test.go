package integrationplugins

import (
	"errors"
	"reflect"
	"testing"
)

func TestExpandCapabilities(t *testing.T) {
	// Save current registry state and restore after test
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })

	// Register a simple capability for integration "test"
	RegisterCapability("test", "cap", CapabilitySpec{
		Generate: func(params map[string]interface{}) ([]CallRule, error) {
			rule := CallRule{Path: "/x", Methods: map[string]RequestConstraint{"GET": {}}}
			return []CallRule{rule}, nil
		},
	})

	callers := []CallerConfig{{
		ID:           "c1",
		Capabilities: []CapabilityConfig{{Name: "cap"}},
	}}

	expanded := ExpandCapabilities("test", callers)

	if len(expanded) != 1 {
		t.Fatalf("expected one caller, got %d", len(expanded))
	}
	got := expanded[0]
	if len(got.Rules) != 1 {
		t.Fatalf("expected one rule, got %d", len(got.Rules))
	}
	rule := got.Rules[0]
	if rule.Path != "/x" {
		t.Errorf("expected rule path '/x', got %s", rule.Path)
	}
	if _, ok := rule.Methods["GET"]; !ok {
		t.Errorf("expected GET method in rule")
	}
	if len(got.Capabilities) != 0 {
		t.Errorf("expected capabilities to be cleared")
	}
}

func TestExpandCapabilitiesUnknown(t *testing.T) {
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })

	callers := []CallerConfig{{ID: "c", Capabilities: []CapabilityConfig{{Name: "unknown"}}}}
	res := ExpandCapabilities("test", callers)
	if len(res) != 1 || len(res[0].Rules) != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res[0].Capabilities) != 0 {
		t.Fatalf("capabilities not cleared")
	}
}

func TestExpandCapabilitiesGenerateError(t *testing.T) {
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })
	RegisterCapability("e", "cap", CapabilitySpec{
		Generate: func(map[string]interface{}) ([]CallRule, error) { return nil, errors.New("boom") },
	})
	callers := []CallerConfig{{ID: "c", Capabilities: []CapabilityConfig{{Name: "cap"}}}}
	res := ExpandCapabilities("e", callers)
	if len(res) != 1 || len(res[0].Rules) != 0 {
		t.Fatalf("expected no rules on error")
	}
	if len(res[0].Capabilities) != 0 {
		t.Fatalf("capabilities not cleared")
	}
}

func TestExpandCapabilitiesNilGenerator(t *testing.T) {
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })
	RegisterCapability("e", "cap", CapabilitySpec{})

	callers := []CallerConfig{{ID: "c", Capabilities: []CapabilityConfig{{Name: "cap"}}}}
	res := ExpandCapabilities("e", callers)
	if len(res) != 1 || len(res[0].Rules) != 0 {
		t.Fatalf("expected no rules without generator")
	}
	if len(res[0].Capabilities) != 0 {
		t.Fatalf("capabilities not cleared")
	}
}

func TestCapabilitiesHelpers(t *testing.T) {
	// Save registry and restore after test
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })

	spec := CapabilitySpec{Generate: func(map[string]interface{}) ([]CallRule, error) { return nil, nil }}
	RegisterCapability("foo", "bar", spec)

	if got := CapabilitiesFor("foo"); len(got) != 1 || got["bar"].Generate == nil {
		t.Fatalf("CapabilitiesFor returned %#v", got)
	}

	all := AllCapabilities()
	if len(all) != 1 || len(all["foo"]) != 1 {
		t.Fatalf("AllCapabilities returned %#v", all)
	}
}

func TestGetCapabilityFallback(t *testing.T) {
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })

	_, spec, ok := ResolveCapability("unknown", "capability")
	if ok {
		t.Fatalf("expected lookup to fail, got ok")
	}
	if !reflect.DeepEqual(spec, CapabilitySpec{}) {
		t.Fatalf("expected zero CapabilitySpec, got %#v", spec)
	}
}

func TestExpandCapabilitiesGlobal(t *testing.T) {
	orig := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = orig })

	RegisterCapability(GlobalIntegration, DangerouslyAllowFullAccess, CapabilitySpec{
		Generate: func(map[string]interface{}) ([]CallRule, error) {
			rule := CallRule{Path: "/**", Methods: map[string]RequestConstraint{"GET": {}}}
			return []CallRule{rule}, nil
		},
	})

	callers := []CallerConfig{{ID: "c", Capabilities: []CapabilityConfig{{Name: DangerouslyAllowFullAccess}}}}
	got := ExpandCapabilities("foo", callers)
	if len(got) != 1 || len(got[0].Rules) != 1 {
		t.Fatalf("unexpected expansion: %+v", got)
	}
	r := got[0].Rules[0]
	if r.Path != "/**" {
		t.Errorf("unexpected path %s", r.Path)
	}
	if _, ok := r.Methods["GET"]; !ok {
		t.Errorf("expected GET method in rule")
	}
}

func TestResolveQualifiedCapabilities(t *testing.T) {
	original := capabilityRegistry
	capabilityRegistry = map[string]map[string]CapabilitySpec{}
	t.Cleanup(func() { capabilityRegistry = original })
	spec := func(path string) CapabilitySpec {
		return CapabilitySpec{Generate: func(map[string]any) ([]CallRule, error) { return []CallRule{{Path: path}}, nil }}
	}
	RegisterCapability("service", "read", spec("/from-service"))
	RegisterCapability("custom", "service.read", spec("/literal"))
	RegisterCapability(GlobalIntegration, DangerouslyAllowFullAccess, spec("/**"))
	for _, tc := range []struct{ route, grant, name, path string }{
		{"service", "read", "read", "/from-service"},
		{"service", "service.read", "read", "/from-service"},
		{"service-dev", "service.read", "service.read", "/from-service"},
		{"custom", "service.read", "service.read", "/literal"},
		{"alias", DangerouslyAllowFullAccess, DangerouslyAllowFullAccess, "/**"},
	} {
		name, _, ok := ResolveCapability(tc.route, tc.grant)
		rules, err := GenerateCapability(tc.route, CapabilityConfig{Name: tc.grant})
		if !ok || err != nil || len(rules) != 1 || rules[0].Path != tc.path || name != tc.name {
			t.Fatalf("%+v, got %q, %v, %v", tc, name, rules, err)
		}
	}
	for _, grant := range []string{"read", "missing.read", "service.", ".read", "service." + DangerouslyAllowFullAccess, "*." + DangerouslyAllowFullAccess, "service.service.read"} {
		if _, err := GenerateCapability("service-dev", CapabilityConfig{Name: grant}); err == nil {
			t.Errorf("granted %q by inference or global fallback", grant)
		}
	}
	if _, err := GenerateCapability("alias", CapabilityConfig{Name: "service.read", Params: map[string]any{"extra": true}}); err == nil {
		t.Fatal("ignored unknown parameter")
	}
}

func TestRequestProtocols(t *testing.T) {
	if err := RequestProtocol("").ValidateMethod("GET"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"http", "websocket", "", "ftp", "HTTP"} {
		var p RequestProtocol
		err := p.UnmarshalText([]byte(raw))
		valid := raw == "http" || raw == "websocket"
		if (err == nil) != valid || valid && string(p) != raw {
			t.Fatalf("protocol %q decoded to %q with %v", raw, p, err)
		}
	}
	for _, tc := range []struct {
		protocol RequestProtocol
		method   string
		valid    bool
	}{
		{ProtocolWebSocket, "GET", true},
		{ProtocolWebSocket, "POST", false},
		{ProtocolHTTP, "PATCH", true},
		{"other", "GET", false},
	} {
		if err := tc.protocol.ValidateMethod(tc.method); (err == nil) != tc.valid {
			t.Errorf("unexpected validation for %+v: %v", tc, err)
		}
	}
}
