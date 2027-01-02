package configfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"

	yaml "go.yaml.in/yaml/v4"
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

func TestBodyLiteralsRoundTrip(t *testing.T) {
	type rule struct{ Body Body }
	const input = `body:
  count: 900719925474099300001
  decimal: 1.00000000000000001
  date: 2027-01-01T09:17:33.00+04:00
  quoted: "1.00000000000000001"
  explicit: !!str 2017
  low: -1e-1024
  high: 1e1024
  stringHigh: "1e1024"
  stringLong: ["1e100000", "1e500", "1e-20"]
  stringDate: "2027-01-01"
  direct: {x: 2, <<: {x: 1, y: 1}}
  inline: {<<: {x: 1, y: 1}, x: 2}
  primary: &primary {x: 1, y: 1}
  secondary: &secondary {x: 2, z: 2}
  multiple: {<<: [*primary, *secondary]}
  override: {<<: [*primary, *secondary], x: 3}
  hex: 0xFF
  enabled: true
  anchor: &empty null
  aliases: [*empty, {item: *empty}]
  styles: [+.5, -01.20, 1.e2, 1_2.34_567890123456789]
  item: &item {123: [null, 0.5, false, {true: "a"}]}
  copy: *item
  merged: {<<: *item, extra: null}
  other: [{x: !!binary eQ==}, {}, [], {"null": null, "": false}]
`
	var r, edited rule
	if err := Decode(strings.NewReader(input), &r); err != nil {
		t.Fatal(err)
	}
	if r.Body["decimal"] != json.Number("1.00000000000000001") ||
		r.Body["count"] != json.Number("900719925474099300001") ||
		r.Body["date"] != "2027-01-01T09:17:33.00+04:00" ||
		r.Body["quoted"] != "1.00000000000000001" || r.Body["explicit"] != "2017" ||
		r.Body["low"] != json.Number("-1e-1024") || r.Body["high"] != json.Number("1e1024") ||
		r.Body["enabled"] != true || r.Body["hex"] != 255 {
		t.Fatalf("wrong literal types %#v", r.Body)
	}
	for key, want := range map[string]string{
		"inline":   `{"x":2,"y":1}`,
		"direct":   `{"x":2,"y":1}`,
		"multiple": `{"x":1,"y":1,"z":2}`,
		"override": `{"x":3,"y":1,"z":2}`,
	} {
		got, err := json.Marshal(r.Body[key])
		if err != nil || string(got) != want {
			t.Fatalf("wrong merge precedence for %s: %s, %v", key, got, err)
		}
	}
	data, err := json.Marshal(r.Body)
	if err != nil || !strings.Contains(string(data), `"aliases":[null,{"item":null}]`) ||
		!strings.Contains(string(data), `"styles":[0.5,-1.20,1e2,12.34567890123456789]`) ||
		!strings.Contains(string(data), `"decimal":1.00000000000000001`) || !strings.Contains(string(data), `"merged":{"123":[null,0.5,false,{"true":"a"}],"extra":null}`) {
		t.Fatalf("invalid JSON rendering %s: %v", data, err)
	}
	out, err := yaml.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := Decode(strings.NewReader(string(out)), &edited); err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(edited.Body)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatalf("YAML edit changed the request predicate\n%s\n%s\n%s", out, data, after)
	}
}

func TestInvalidBodyLiterals(t *testing.T) {
	for _, invalid := range []string{
		`[1]`, `{x: .nan}`, `{x: .inf}`, `{x: -.inf}`, `{x: 1e1025}`, `{x: -1e-1025}`,
		"{x: " + strings.Repeat("1", 257) + "}", `{x: 1e1000000}`,
		`{x: !!float "."}`, `{x: !!binary "?"}`, `{x: [!!binary "?"]}`, `{x: {y: 1, y: 2}}`,
		`{x: &cycle [*cycle]}`, `{x: {<<: bad}}`, `{x: [1, {y: .inf}]}`,
		`{x: {1: a, "1": b}}`, `{null: true}`, `{x: {null: true}}`,
		`{key: 1, !!binary a2V5: 2}`, `{x: &a key, *a: 1, key: 2}`,
	} {
		var r struct{ Body Body }
		if err := Decode(strings.NewReader("body: "+invalid), &r); err == nil {
			t.Errorf("accepted %s as %#v", invalid, r.Body)
		}
	}
}

func FuzzPolicyNumberRoundTrip(f *testing.F) {
	for _, value := range []string{"0", "-0", "-0.0", "1.2e+03", "2.3e-1024", "1e1024", "3.1e100000", "2e-50", "900719925474099300001", "1.00000000000000001", strings.Repeat("9", 256)} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, number string) {
		if len(number) == 0 || len(number) > 300 || number != strings.TrimSpace(number) ||
			(number[0] != '-' && (number[0] < '0' || number[0] > '9')) || !json.Valid([]byte(number)) {
			return
		}
		type rule struct{ Body Body }
		var before, after rule
		err := Decode(strings.NewReader("body: {item: "+number+"}"), &before)
		if !NumberInRange(number) {
			if err == nil {
				t.Fatal("accepted an out-of-range number")
			}
			return
		}
		if err != nil || before.Body["item"] != json.Number(number) {
			t.Fatalf("lost %q in YAML: %#v, %v", number, before, err)
		}
		out, err := yaml.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		if err := Decode(strings.NewReader(string(out)), &after); err != nil || after.Body["item"] != json.Number(number) {
			t.Fatalf("lost %q after editing: %s, %v", number, out, err)
		}
	})
}

func TestPatternSelector(t *testing.T) {
	var c struct{ Pattern Pattern }
	if err := Decode(strings.NewReader("pattern: 'workers-[0-9]+'"), &c); err != nil || c.Pattern != "workers-[0-9]+" {
		t.Fatal(c, err)
	}
	for _, doc := range []string{"pattern: ''", "pattern: null"} {
		if err := Decode(strings.NewReader(doc), &c); err == nil {
			t.Errorf("accepted an empty selector %q", doc)
		}
	}
}

func TestCompilePattern(t *testing.T) {
	for _, tc := range []struct{ pattern, yes, no string }{
		{`get|put`, "get", "get-all"},
		{`get|put`, "put", "output"},
		{`(?m)^get$`, "get", "get\nput"},
		{`(?i)one(?-i)Two`, "ONETwo", "ONETWO"},
		{`\Q.*`, ".*", "anything"},
		{`[[:digit:]]+\p{L}`, "42π", "42!!"},
		{``, "", "a"},
	} {
		re, err := CompilePattern(tc.pattern)
		if err != nil || !re.MatchString(tc.yes) || re.MatchString(tc.no) {
			t.Errorf("pattern %q compiled to %v, error %v", tc.pattern, re, err)
		}
	}
	for _, expr := range []string{`x)|(?:y`, `(?=x)`, `(a)\1`, "["} {
		if _, err := CompilePattern(expr); err == nil {
			t.Errorf("accepted malformed or unsupported pattern %q", expr)
		}
	}
}

func TestFieldValues(t *testing.T) {
	var c struct{ Query FieldValues }
	const doc = `query:
  name: 'value.*'
  size: "001"
  repeated: [a, b, b]
  required: []
  empty: ''
  mode: &mode csv
  copy: *mode
`
	if err := Decode(strings.NewReader(doc), &c); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(c.Query)
	if err != nil || string(got) != `{"copy":["csv"],"empty":[""],"mode":["csv"],"name":["value.*"],"repeated":["a","b","b"],"required":[],"size":["001"]}` {
		t.Fatalf("unexpected exact values %s, %v", got, err)
	}
	for _, bad := range []string{"null", "[null]", "[a, [b]]", "{object: value}"} {
		if err := Decode(strings.NewReader("query: {mode: "+bad+"}"), &c); err == nil {
			t.Errorf("accepted invalid exact value %q", bad)
		}
	}
}
