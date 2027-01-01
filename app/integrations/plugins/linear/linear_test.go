package linear_test

import (
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins/linear"
)

func TestLinearCapabilities(t *testing.T) {
	caps := integrationplugins.CapabilitiesFor("linear")
	if len(caps) != 3 {
		t.Fatalf("expected 3 capabilities, got %d", len(caps))
	}

	tests := []struct {
		name   string
		path   string
		method string
	}{
		{"create_task", "/graphql", "POST"},
		{"update_status", "/graphql", "POST"},
		{"add_comment", "/graphql", "POST"},
	}

	for _, tt := range tests {
		spec, ok := caps[tt.name]
		if !ok {
			t.Fatalf("%s not registered", tt.name)
		}
		if _, err := spec.Generate(nil); err == nil {
			t.Fatal("accepted a capability without a document")
		}
		doc := "mutation " + tt.name + " { approved }"
		rules, err := spec.Generate(map[string]any{"query": doc})
		if err != nil {
			t.Fatalf("generate failed: %v", err)
		}
		if len(rules) != 1 {
			t.Fatalf("expected 1 rule for %s", tt.name)
		}
		r := rules[0]
		if r.Path != tt.path {
			t.Errorf("%s path mismatch: %s", tt.name, r.Path)
		}
		if rc := r.Methods[tt.method]; !rc.GraphQL || rc.Body["query"] != doc || rc.Body["operationName"] != tt.name {
			t.Errorf("%s missing GraphQL constraint for method %s", tt.name, tt.method)
		}
	}
}
