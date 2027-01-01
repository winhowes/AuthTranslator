package openai_test

import (
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins/openai"
)

func TestOpenAICapabilities(t *testing.T) {
	caps := integrationplugins.CapabilitiesFor("openai")
	if len(caps) != 5 {
		t.Fatalf("expected 5 capabilities, got %d", len(caps))
	}

	tests := []struct {
		name   string
		path   string
		method string
	}{
		{"chat_completion", "/v1/chat/completions", "POST"},
		{"list_models", "/v1/models", "GET"},
		{"create_response", "/v1/responses", "POST"},
		{"responses_websocket", "/v1/responses", "GET"},
		{"create_embedding", "/v1/embeddings", "POST"},
	}

	for _, tt := range tests {
		spec, ok := caps[tt.name]
		if !ok {
			t.Fatalf("%s not registered", tt.name)
		}
		rules, err := spec.Generate(nil)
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
	}
}

func TestOpenAIModelScope(t *testing.T) {
	generate := func(name string, params map[string]any) ([]integrationplugins.CallRule, error) {
		return integrationplugins.GenerateCapability("assistant", integrationplugins.CapabilityConfig{Name: "openai." + name, Params: params})
	}
	for _, name := range []string{"create_response", "chat_completion", "create_embedding"} {
		rules, err := generate(name, nil)
		if err != nil || len(rules) != 1 || rules[0].Methods["POST"].Body != nil {
			t.Fatalf("%s should allow streaming input without a restriction: %+v, %v", name, rules, err)
		}
		for _, tc := range []struct {
			option any
			want   []string
		}{
			{"small", []string{"small"}},
			{[]string{"one", "two"}, []string{"one", "two"}},
			{[]any{"small", "ft:base:custom:42"}, []string{"small", "ft:base:custom:42"}},
		} {
			rules, err := generate(name, map[string]any{"model": tc.option})
			if err != nil || len(rules) != len(tc.want) {
				t.Fatalf("%s %+v: %v", name, tc.option, err)
			}
			for i, id := range tc.want {
				if rules[i].Methods["POST"].Body["model"] != id {
					t.Errorf("expected %s constraint %q, got %+v", name, id, rules[i])
				}
			}
		}
		for _, bad := range []any{"", "  ", nil, 1, []any{}, []any{"a", false}, []any{"a", "a"}} {
			if _, err := generate(name, map[string]any{"model": bad}); err == nil {
				t.Errorf("%s accepted %+v", name, bad)
			}
		}
	}
	for name, kind := range map[string]integrationplugins.RequestProtocol{"list_models": "http", "responses_websocket": "websocket"} {
		rules, err := generate(name, nil)
		if err != nil || len(rules) != 1 || rules[0].Methods["GET"].Protocol != kind {
			t.Errorf("%s: %+v, %v", name, rules, err)
		}
		if _, err := generate(name, map[string]any{"model": "a"}); err == nil {
			t.Errorf("%s cannot enforce model IDs", name)
		}
	}
}
