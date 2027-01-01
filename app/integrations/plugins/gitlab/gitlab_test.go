package gitlab_test

import (
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins/gitlab"
)

func TestGitlabCapabilities(t *testing.T) {
	caps := integrationplugins.CapabilitiesFor("gitlab")
	if len(caps) != 3 {
		t.Fatalf("expected 3 capabilities, got %d", len(caps))
	}

	tests := []struct {
		name   string
		path   string
		method string
	}{
		{"comment", "/api/v4/projects/42/issues/*/notes", "POST"},
		{"create_issue", "/api/v4/projects/42/issues", "POST"},
		{"update_issue", "/api/v4/projects/42/issues/*", "PUT"},
	}

	for _, tt := range tests {
		spec, ok := caps[tt.name]
		if !ok {
			t.Fatalf("%s not registered", tt.name)
		}
		params := map[string]interface{}{"project": "42"}
		rules, err := spec.Generate(params)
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
		if _, ok := r.Methods[tt.method]; !ok {
			t.Errorf("%s missing method %s", tt.name, tt.method)
		}

		if _, err := spec.Generate(nil); err == nil {
			t.Errorf("expected error for missing project in %s", tt.name)
		}
	}
}

func TestProjectID(t *testing.T) {
	spec := integrationplugins.CapabilitiesFor("gitlab")["create_issue"]
	for _, value := range []any{nil, "", 0, -2, "0", "01", "+1", "3.0", float64(3), "9223372036854775808", "*", "group/name", "group%2Fname", []string{"3"}} {
		if _, err := spec.Generate(map[string]any{"project": value}); err == nil {
			t.Errorf("accepted %v", value)
		}
	}
	for _, value := range []any{"42", int(42), int64(42), uint64(42)} {
		rules, err := spec.Generate(map[string]any{"project": value})
		if err != nil || len(rules) != 1 || rules[0].Path != "/api/v4/projects/42/issues" {
			t.Errorf("project %v: %v, %v", value, rules, err)
		}
	}
}
