package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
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
	if err := validateAllowlistEntries(entries); err != nil {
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
	if err := validateAllowlistEntries(entries); err != nil {
		t.Fatal(err)
	}
	callers, err := buildAllowlist("example", entries[0].Callers)
	if err != nil {
		t.Fatal(err)
	}
	check := &requestCheck{}
	if _, ok, _ := check.allowed("example", callers, "service", "/", "GET"); ok {
		t.Fatal("empty permissions inherited wildcard access")
	}
	if _, ok, _ := check.allowed("example", callers, "other", "/", "GET"); !ok {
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
