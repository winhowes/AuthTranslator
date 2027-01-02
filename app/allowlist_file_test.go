package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

func TestLoadAllowlistsInvalidFile(t *testing.T) {
	_, err := loadAllowlists("nonexistent.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadDenylistsInvalidFile(t *testing.T) {
	_, err := loadDenylists("nonexistent.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadAllowlistsInvalidYAML(t *testing.T) {
	tmp, err := os.CreateTemp("", "bad*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("{invalid}"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	_, err = loadAllowlists(tmp.Name())
	if err == nil {
		t.Fatal("expected YAML unmarshal error")
	}
}

func TestLoadDenylistsInvalidYAML(t *testing.T) {
	tmp, err := os.CreateTemp("", "bad*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("{invalid}"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	_, err = loadDenylists(tmp.Name())
	if err == nil {
		t.Fatal("expected YAML unmarshal error")
	}
}

func TestLoadAllowlistsUnknownField(t *testing.T) {
	tmp, err := os.CreateTemp("", "unknown*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("[{\"bogus\":1}]"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	if _, err := loadAllowlists(tmp.Name()); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestLoadDenylistsUnknownField(t *testing.T) {
	tmp, err := os.CreateTemp("", "unknown*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("[{\"bogus\":1}]"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	if _, err := loadDenylists(tmp.Name()); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestLoadAllowlistsEmptyFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "empty*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	tmp.Close()

	if _, err := loadAllowlists(tmp.Name()); err == nil {
		t.Fatal("an empty file must not clear live state")
	}
}

func TestLoadDenylistsEmptyFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "empty*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	tmp.Close()

	if _, err := loadDenylists(tmp.Name()); err == nil {
		t.Fatal("an empty file must not clear live state")
	}
}

func TestLoadAllowlistsURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"integration":"test","callers":[]}]`))
	}))
	defer srv.Close()

	entries, err := loadAllowlists(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 || entries[0].Integration != "test" {
		t.Fatalf("unexpected entries %+v", entries)
	}
}

func TestLoadDenylistsURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"integration":"test","callers":[]}]`))
	}))
	defer srv.Close()

	entries, err := loadDenylists(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 || entries[0].Integration != "test" {
		t.Fatalf("unexpected entries %+v", entries)
	}
}

func TestLoadParameterlessCapabilityFromCLI(t *testing.T) {
	file := writeTempFile(t, `- integration: example
  callers:
    - id: service
      capabilities:
        - name: dangerously_allow_full_access
          params: null
`)
	defer os.Remove(file)
	entries, err := loadAllowlists(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || len(entries[0].Callers) != 1 || len(entries[0].Callers[0].Capabilities) != 1 || entries[0].Callers[0].Capabilities[0].Params != nil {
		t.Fatal("lost the CLI's parameterless capability")
	}
}

func TestExplicitEmptyRulesOverrideWildcard(t *testing.T) {
	file := writeTempFile(t, `- integration: example
  callers:
  - id: service
    rules: []
  - id: "*"
    rules: [{path: /, methods: {GET: {}}}]
`)
	defer os.Remove(file)
	entries, err := loadAllowlists(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileAllowlists(entries); err != nil {
		t.Fatal(err)
	}
	callers, err := buildAllowlist("example", entries[0].Callers)
	if err != nil {
		t.Fatal(err)
	}
	check := &requestCheck{}
	if _, ok, _ := check.allowed(callers, "service", "/", "GET"); ok {
		t.Fatal("empty permissions inherited wildcard access")
	}
	if _, ok, _ := check.allowed(callers, "other", "/", "GET"); !ok {
		t.Fatal("wildcard access was lost for an unrelated caller")
	}
}

func TestPolicyFieldsNamedBodyAndParams(t *testing.T) {
	makeFile := func(methods string) string {
		file := writeTempFile(t, "- integration: test\n  callers:\n  - id: service\n    rules:\n    - path: /\n      methods: "+methods+"\n")
		t.Cleanup(func() { os.Remove(file) })
		return file
	}
	for _, methods := range []string{
		"{GET: {headers: {body: [null]}}}",
		"{GET: {query: {params: [~]}}}",
		"{GET: {query: {body: null}}}",
		"{GET: {headers: {params: null}}}",
		"{GET: {body: null}}",
		"{params: null}",
		"{body: {query: {x: [null]}}}",
		"{GET: {body: {source: &spec {params: [null]}}, headers: {<<: *spec}}}",
		"{GET: {body: {source: &spec {params: [null]}}, query: {<<: [*spec]}}}",
		"{GET: {body: {source: &queryKey query}, *queryKey: {params: [null]}}}",
		"{GET: {!!binary cXVlcnk=: {body: [null]}}}",
	} {
		f := makeFile(methods)
		if _, err := loadAllowlists(f); err == nil {
			t.Errorf("allowlist accepted %s", methods)
		}
		if _, err := loadDenylists(f); err == nil {
			t.Errorf("denylist accepted %s", methods)
		}
	}
	for _, methods := range []string{
		"{GET: {body: {body: null, params: [null]}, headers: {body: []}, query: {params: [ok]}}}",
		"{body: {body: {id: null}}, params: {headers: {params: [ok]}}}",
		"{query: {body: {nullable: null}}, headers: {body: {data: [null]}}}",
	} {
		f := makeFile(methods)
		if _, err := loadAllowlists(f); err != nil {
			t.Errorf("allowlist rejected %s: %v", methods, err)
		}
		if _, err := loadDenylists(f); err != nil {
			t.Errorf("denylist rejected %s: %v", methods, err)
		}
	}
}

func TestPolicyBodyLiterals(t *testing.T) {
	for _, tc := range []struct{ name, policy, match, different string }{
		{"decimal", "1.00000000000000001", "1.000000000000000010", "1"},
		{"id", "991234567899876543210", "991234567899876543210", "991234567899876500000"},
		{"precise exponent", "2.00000000000000001e-50", "2.00000000000000001e-50", "2e-50"},
		{"date", "2027-01-01", `"2027-01-01"`, `"2027-01-02"`},
		{"object keys", "{123: {true: false}}", `{"123":{"true":false}}`, `{"123":{"true":true}}`},
		{"quoted identifier", `"00123"`, `"00123"`, "123"},
		{"arrays and null", "[null, {x: 1.00000000000000001}]", `[{"x":1.00000000000000001},null]`, `[null,{"x":1}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := writeTempFile(t, "- integration: test\n  callers:\n  - id: service\n    rules:\n    - path: /\n      methods: {POST: {body: {value: "+tc.policy+"}}}\n")
			defer os.Remove(f)
			allow, err := loadAllowlists(f)
			if err != nil {
				t.Fatal(err)
			}
			deny, err := loadDenylists(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []RequestConstraint{allow[0].Callers[0].Rules[0].Methods["POST"], deny[0].Callers[0].Rules[0].Methods["POST"]} {
				for _, literal := range []string{tc.match, tc.different} {
					received, ok := decodePolicyBody([]byte(`{"value":` + literal + "}"))
					if !ok || matchBodyMap(received, c.Body) != (literal == tc.match) {
						t.Errorf("policy %s (%T) compared incorrectly to %s", tc.policy, c.Body["value"], literal)
					}
				}
			}
		})
	}
}

func BenchmarkLoadBodyPolicies(b *testing.B) {
	var doc strings.Builder
	doc.WriteString("- integration: orders\n  callers:\n")
	for i := range 1000 {
		fmt.Fprintf(&doc, "  - id: service-%d\n    rules:\n      - path: /orders\n        methods: {POST: {body: {id: %d, price: 1.01, meta: [null, {kind: widget}]}}}\n", i, i)
	}
	input := doc.String()
	b.ReportAllocs()
	b.SetBytes(int64(len(input)))
	for b.Loop() {
		var entries []AllowlistEntry
		if err := configfile.Decode(strings.NewReader(input), &entries); err != nil || len(entries) != 1 || len(entries[0].Callers) != 1000 {
			b.Fatal("failed to read policy", err)
		}
	}
}

func TestProtocolPoliciesFromFile(t *testing.T) {
	const policy = `- integration: events
  callers:
    - id: "*"
      rules:
        - path: /feed
          methods: {GET: {protocol: %s}}
`
	for _, bad := range []string{"ftp", "null", "''", "[]"} {
		path := writeTempFile(t, fmt.Sprintf(policy, bad))
		if _, err := loadAllowlists(path); err == nil {
			t.Errorf("accepted protocol %s", bad)
		}
		if _, err := loadDenylists(path); err == nil {
			t.Errorf("accepted deny protocol %s", bad)
		}
	}
	file := writeTempFile(t, strings.Replace(fmt.Sprintf(policy, "websocket"), "GET", "POST", 1))
	entries, err := loadAllowlists(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileAllowlists(entries); err == nil || !strings.Contains(err.Error(), "websocket requires GET") {
		t.Errorf("incompatible method: %v", err)
	}
	for _, protocol := range []string{"http", "websocket"} {
		file := writeTempFile(t, fmt.Sprintf(policy, protocol))
		allow, err := loadAllowlists(file)
		if err != nil {
			t.Fatal(err)
		}
		deny, err := loadDenylists(file)
		if err != nil {
			t.Fatal(err)
		}
		allowed, err := compileAllowlists(allow)
		if err != nil {
			t.Fatal(err)
		}
		blocked, err := buildDenylist("events", deny[0].Callers)
		if err != nil {
			t.Fatal(err)
		}
		for _, upgrade := range []bool{false, true} {
			r := httptest.NewRequest("GET", "/feed", nil)
			if upgrade {
				r.Header.Set("Connection", "keep-alive, Upgrade")
				r.Header.Set("Upgrade", "WebSocket")
				r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
				r.Header.Set("Sec-WebSocket-Version", "13")
			}
			check := requestCheck{r: r}
			want := upgrade == (protocol == "websocket")
			_, matches, _ := check.allowed(allowed["events"], "", "/feed", "GET")
			denied, _ := check.denied(blocked, "")
			if matches != want || denied != want {
				t.Errorf("%s upgrade %v: allow=%v, deny=%v", protocol, upgrade, matches, denied)
			}
		}
	}
}

func TestPolicyRegexYAML(t *testing.T) {
	const doc = `- integration: reports
  callers:
    - id_regex: 'team-\d+'
      rules:
        - path_regex: '/v[12]/jobs/\d+'
          methods:
            POST:
              headers: {X-Literal: 'a.*'}
              headers_regex: {host: '(?i)reports\.example(:443)?', x-region: 'us|eu'}
              query: {version: '1'}
              query_regex: {format: 'csv|json'}
              body: {active: true}
              body_regex:
                metadata: {team: 'ops-.*', id: 9007199254740993, retired: null}
                tags: ['release-\d+']
`
	file := writeTempFile(t, doc)
	a, err := loadAllowlists(file)
	if err != nil {
		t.Fatal(err)
	}
	d, err := loadDenylists(file)
	if err != nil {
		t.Fatal(err)
	}
	allow, err := compileAllowlists(a)
	if err != nil {
		t.Fatal(err)
	}
	deny, err := compileDenylists(d)
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"active":true,"metadata":{"team":"ops-blue","env":"dev","id":9007199254740993,"retired":null},"tags":["topic","release-17"]}`
	for _, tc := range []struct {
		name        string
		edit        func(*http.Request)
		data        string
		allow, deny bool
	}{
		{"all", nil, body, true, true},
		{"repeated header", func(r *http.Request) { r.Header.Add("X-Region", "eu") }, body, true, true},
		{"mixed header", func(r *http.Request) { r.Header.Add("X-Region", "other") }, body, false, true},
		{"mixed query", func(r *http.Request) { r.URL.RawQuery += "&format=xml" }, body, false, true},
		{"partial query", func(r *http.Request) { r.URL.RawQuery = "format=csv-extra&version=1" }, body, false, false},
		{"missing query", func(r *http.Request) { r.URL.RawQuery = "version=1" }, body, false, false},
		{"invalid query", func(r *http.Request) { r.URL.RawQuery += "&bad=%zz" }, body, false, true},
		{"literal header", func(r *http.Request) { r.Header.Set("X-Literal", "abc") }, body, false, false},
		{"host", func(r *http.Request) { r.Host = "reports.example.invalid" }, body, false, false},
		{"missing header", func(r *http.Request) { r.Header.Del("X-Region") }, body, false, false},
		{"wrong method", func(r *http.Request) { r.Method = "DELETE" }, body, false, false},
		{"literal body", nil, strings.Replace(body, "true", "false", 1), false, false},
		{"wrong type", nil, strings.Replace(body, `"ops-blue"`, "123", 1), false, false},
		{"exact number", nil, strings.Replace(body, "9007199254740993", "9007199254740993.0", 1), true, true},
		{"adjacent number", nil, strings.Replace(body, "9007199254740993", "9007199254740992", 1), false, false},
		{"number as text", nil, strings.Replace(body, "9007199254740993", `"9007199254740993"`, 1), false, false},
		{"null as text", nil, strings.Replace(body, "null", `"null"`, 1), false, false},
		{"missing nullable field", nil, strings.Replace(body, `,"retired":null`, "", 1), false, false},
		{"nested body", nil, strings.Replace(body, "ops-blue", "dev", 1), false, false},
		{"array", nil, strings.Replace(body, "release-17", "release-x", 1), false, false},
		{"malformed JSON", nil, "{", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRequest("POST", "https://REPORTS.example:443/v2/jobs/42?version=1&format=csv&format=json", "application/json", []byte(tc.data))
			r.Header.Set("X-Region", "us")
			r.Header.Set("X-Literal", "a.*")
			if tc.edit != nil {
				tc.edit(r)
			}
			check := requestCheck{r: r}
			blocked, _ := check.denied(deny["reports"], "team-3")
			_, granted, reason := check.allowed(allow["reports"], "team-3", r.URL.Path, r.Method)
			if granted != tc.allow || blocked != tc.deny || strings.Contains(reason, "ops-") {
				t.Fatalf("allow=%v deny=%v reason=%q", granted, blocked, reason)
			}
		})
	}
}

func TestInvalidRegexSelectorsInFiles(t *testing.T) {
	for _, tmpl := range []string{
		"{id_regex: '', rules: []}",
		"{id_regex: null, rules: []}",
		"{rules: [{path_regex: '', methods: {GET: {}}}]}",
		"{rules: [{path: /, methods: {GET: {headers_regex: {params: null}}}}]}",
		"{rules: [{path: /, methods: {GET: {query_regex: {body: null}}}}]}",
		"{rules: [{path: /, methods: {POST: {body_regex: {a: x, a: y}}}}]}",
	} {
		file := writeTempFile(t, "- integration: reports\n  callers: ["+tmpl+"]\n")
		if _, err := loadAllowlists(file); err == nil {
			t.Errorf("loaded %s in allowlist", tmpl)
		}
		if _, err := loadDenylists(file); err == nil {
			t.Errorf("loaded %s in denylist", tmpl)
		}
	}
}
