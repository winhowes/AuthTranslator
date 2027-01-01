package slack_test

import (
	"testing"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins/slack"
)

func TestSlackCapabilities(t *testing.T) {
	caps := integrationplugins.CapabilitiesFor("slack")
	if len(caps) != 3 {
		t.Fatalf("expected 3 capabilities, got %d", len(caps))
	}

	spec, ok := caps["post_as"]
	if !ok {
		t.Fatalf("post_as not registered")
	}
	rules, err := spec.Generate(map[string]interface{}{"username": "bot"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}
	rule := rules[0]
	if rule.Path != "/api/chat.postMessage" {
		t.Errorf("unexpected path %s", rule.Path)
	}
	rc, ok := rule.Methods["POST"]
	if !ok {
		t.Fatalf("missing POST method")
	}
	if rc.Body["username"] != "bot" {
		t.Errorf("username not propagated")
	}

	// missing username should error
	if _, err := spec.Generate(map[string]interface{}{}); err == nil {
		t.Errorf("expected error for missing username")
	}

	spec2, ok := caps["post_channels_as"]
	if !ok {
		t.Fatalf("post_channels_as not registered")
	}
	params := map[string]interface{}{
		"username": "bot",
		"channels": []interface{}{"c1", "c2"},
	}
	rules, err = spec2.Generate(params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
	for i, want := range []string{"c1", "c2"} {
		rule = rules[i]
		rc, ok = rule.Methods["POST"]
		if !ok {
			t.Fatalf("rule %d missing POST method", i)
		}
		if got := rc.Body["username"]; got != "bot" {
			t.Errorf("rule %d username not propagated: %v", i, got)
		}
		if got := rc.Body["channel"]; got != want {
			t.Errorf("rule %d channel not propagated: %v", i, got)
		}
	}

	// missing fields should error
	if _, err := spec2.Generate(map[string]interface{}{"username": "bot"}); err == nil {
		t.Errorf("expected error for missing channels")
	}

	spec3, ok := caps["post_channels"]
	if !ok {
		t.Fatalf("post_channels not registered")
	}
	params = map[string]interface{}{
		"channels": []interface{}{"c1"},
	}
	rules, err = spec3.Generate(params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rules))
	}
	rule = rules[0]
	rc, ok = rule.Methods["POST"]
	if !ok {
		t.Fatalf("missing POST method")
	}
	if got := rc.Body["channel"]; got != "c1" {
		t.Errorf("channels not propagated: %v", got)
	}

	// missing channels should error
	if _, err := spec3.Generate(map[string]interface{}{}); err == nil {
		t.Errorf("expected error for missing channels")
	}
}

func TestLiteralChannels(t *testing.T) {
	caps := integrationplugins.CapabilitiesFor("slack")
	for _, name := range []string{"post_channels", "post_channels_as"} {
		for _, bad := range []any{nil, []any{}, map[string]any{}, 42, "", "C1", "*", "C 2", "C2\n", "C2\x00"} {
			p := map[string]any{"channels": []any{"C1", bad}}
			if name == "post_channels_as" {
				p["username"] = "bot"
			}
			if rules, err := caps[name].Generate(p); err == nil || len(rules) != 0 {
				t.Errorf("%s generated a partial or invalid rule for %v", name, bad)
			}
		}
	}
}
