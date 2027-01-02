package plugins

import (
	"bytes"
	"reflect"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

func TestRequestConstraintQueryRoundTrip(t *testing.T) {
	input := []byte(`
- integration: foo
  callers:
  - id: u1
    rules:
    - path: /x
      methods:
        GET:
          query:
            a: ["1"]
            b: abc
`)
	var entries []AllowlistEntry
	if err := yaml.Unmarshal(input, &entries); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(entries) != 1 || len(entries[0].Callers) != 1 {
		t.Fatalf("unexpected entries: %#v", entries)
	}
	q := entries[0].Callers[0].Rules[0].Methods["GET"].Query
	if !reflect.DeepEqual(map[string][]string(q), map[string][]string{"a": {"1"}, "b": {"abc"}}) {
		t.Fatalf("query not parsed: %#v", q)
	}
	out, err := yaml.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(out, []byte("query:")) {
		t.Fatalf("query missing from output: %s", out)
	}
}

func TestRulesOmitOnlyWhenAbsent(t *testing.T) {
	for _, caller := range []CallerConfig{{ID: "denied", Rules: Rules{}}, {ID: "absent"}, {ID: "read", Rules: Rules{{Path: "/"}}}} {
		data, err := yaml.Marshal(caller)
		if err != nil {
			t.Fatal(err)
		}
		var result CallerConfig
		if err := yaml.Unmarshal(data, &result); err != nil || !reflect.DeepEqual(result, caller) {
			t.Fatalf("rule presence lost in %s, error %v", data, err)
		}
	}
}
