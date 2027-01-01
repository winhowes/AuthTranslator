package configfile

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
)

func TestDecode(t *testing.T) {
	type config struct {
		Params map[string]any
		Body   map[string]any
		Query  map[string][]string
		List   []string
		More   []string
	}
	for _, tc := range []struct {
		doc string
		ok  bool
	}{
		{"list: [valid]", true},
		{"params: null", true},
		{"body: {item: null}", true},
		{"body: null", false},
		{"query: {body: [], params: [value]}", true},
		{"query: {body: [null]}", false},
		{"!!binary cXVlcnk=: {body: [null]}", false},
		{"{params: {source: &q query}, *q: {params: [null]}}", false},
		{"{params: {source: &q query}, *q: {body: [ok]}}", true},
		{"params: {alias: &shared [a]}\nlist: *shared\nmore: *shared", true},
		{"params: {alias: &shared [null]}\nlist: *shared", false},
		{"list: [null]", false},
		{"list:\n -", false},
		{"", false},
		{"{}", true},
		{"null", false},
		{"{}\n---\n{}", false},
		{"{}\n---\n[", false},
		{"unknown: sensitive", false},
		{"list: sensitive", false},
		{"list: [", false},
	} {
		var cfg config
		err := Decode(strings.NewReader(tc.doc), &cfg)
		if (err == nil) != tc.ok || err != nil && strings.Contains(err.Error(), "sensitive") {
			t.Errorf("Decode(%q) returned %v", tc.doc, err)
		}
	}
}

func TestDecodeLimitAndReadErrors(t *testing.T) {
	var cfg any
	if err := Decode(iotest.ErrReader(errors.New("private")), &cfg); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("expected a redacted read error, got %v", err)
	}
	if err := Decode(strings.NewReader(strings.Repeat("x", MaxSize+1)), &cfg); err == nil || !strings.Contains(err.Error(), "16 MiB") {
		t.Fatalf("expected an oversize error, got %v", err)
	}
}

func TestPolicyStructureAndScalarTypes(t *testing.T) {
	type plugin struct {
		ID     string
		Params map[string]any
	}
	var results []plugin
	const valid = `# Settings shared by two routes
- id: "01"
  params: &common {retries: 3, enabled: true, note: null, label: on}
- id: "02"
  params: *common
...
`
	if err := Decode(strings.NewReader(valid), &results); err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].ID != "01" || results[1].ID != "02" {
		t.Fatalf("unexpected identities: %v", results)
	}
	for _, cfg := range results {
		p := cfg.Params
		if note, ok := p["note"]; !ok || note != nil || p["retries"] != 3 || p["enabled"] != true || p["label"] != "on" {
			t.Fatalf("plugin settings changed: %#v", p)
		}
	}
	for _, input := range []string{
		"- id: valid\n  id: sensitive",
		"- id: valid\n  params: {key: safe, key: sensitive}",
		"- id: valid\n  params: &settings {unknown: sensitive}\n- <<: *settings",
		"- id: valid\n  params: &settings {loop: *settings}",
		"- id: valid\n---\n",
		"- id: valid\n...\n---\n- id: sensitive",
		"- id: valid\n...\n---\n[",
		"- id: valid\n- null",
		"# comment only",
	} {
		var cfg []plugin
		if err := Decode(strings.NewReader(input), &cfg); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("expected a redacted error for %q, got %v", input, err)
		}
	}
}

func BenchmarkDecodePolicy(b *testing.B) {
	type rule struct {
		Path    string
		Methods map[string]map[string]any
	}
	type caller struct {
		ID    string
		Rules []rule
	}
	for _, n := range []int{1, 1000} {
		b.Run(fmt.Sprintf("callers=%d", n), func(b *testing.B) {
			var input strings.Builder
			for i := 0; i < n; i++ {
				fmt.Fprintf(&input, "- id: service-%d\n  rules:\n    - path: /items/*\n      methods: {GET: {}}\n", i)
			}
			data := input.String()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				var policy []caller
				if err := Decode(strings.NewReader(data), &policy); err != nil || len(policy) != n {
					b.Fatalf("decoded %d callers, error %v", len(policy), err)
				}
			}
		})
	}
}

func TestAliasRetainsFieldContext(t *testing.T) {
	type config struct {
		Params  map[string]any
		Plugin  struct{ Params map[string]any }
		Headers map[string][]string
	}
	// The first reference is a valid parameterless plugin. Reusing the
	// same anchor as a header map requires a fresh structural check.
	var cfg config
	const doc = `params: {source: &same {params: null}}
plugin: *same
headers: *same
`
	if err := Decode(strings.NewReader(doc), &cfg); err == nil || !strings.Contains(err.Error(), "unexpected null") {
		t.Fatalf("lost the map context on an alias: %v", err)
	}
}
