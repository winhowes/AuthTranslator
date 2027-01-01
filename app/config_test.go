package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

func TestLoadConfigInvalidFile(t *testing.T) {
	_, err := loadConfig("nonexistent.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadConfigInvalidYAML(t *testing.T) {
	tmp, err := os.CreateTemp("", "bad*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("{invalid}"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	_, err = loadConfig(tmp.Name())
	if err == nil {
		t.Fatal("expected YAML unmarshal error")
	}
}

func TestLoadConfigUnknownField(t *testing.T) {
	tmp, err := os.CreateTemp("", "unknown*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString("{\"bogus\": 1}"); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	if _, err := loadConfig(tmp.Name()); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

func TestLoadConfigValid(t *testing.T) {
	tmp, err := os.CreateTemp("", "good*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	data := `{"integrations":[{"name":"a","destination":"http://ex"}]}`
	if _, err := tmp.WriteString(data); err != nil {
		t.Fatal(err)
	}
	tmp.Close()

	cfg, err := loadConfig(tmp.Name())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Integrations) != 1 || cfg.Integrations[0].Name != "a" || cfg.Integrations[0].Destination != "http://ex" {
		t.Fatalf("unexpected config %+v", cfg)
	}
}

func TestLoadConfigExample(t *testing.T) {
	path := filepath.Join("..", "examples", "config.yaml")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error loading example config: %v", err)
	}
	if len(cfg.Integrations) == 0 {
		t.Fatal("expected at least one integration in example config")
	}
}

func TestLoadConfigURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"integrations":[{"name":"remote","destination":"http://ex"}]}`))
	}))
	defer srv.Close()

	cfg, err := loadConfig(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Integrations) != 1 || cfg.Integrations[0].Name != "remote" {
		t.Fatalf("unexpected config %+v", cfg)
	}
}

func TestLoadConfigEmptyFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "emptycfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	tmp.Close()

	if _, err := loadConfig(tmp.Name()); err == nil {
		t.Fatal("an empty file must not clear live state")
	}
}

func TestLoadConfigRequiresSingleCompleteDocument(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cfg")
	for _, input := range []string{
		"{}", "null", "integrations: null", "integrations: [null]",
		"integrations: [{name: service, destination: 'http://example.org', incoming_auth: [null]}]",
		"integrations: [{name: service, destination: 'http://example.org', outgoing_auth: null}]",
		"integrations: []\n---\n{}", "integrations: []\n---\n[",
	} {
		if err := os.WriteFile(file, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(file); err == nil {
			t.Fatalf("accepted invalid input %q", input)
		}
	}
	if err := os.WriteFile(file, []byte("integrations: []\n# complete\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig(file); err != nil || len(cfg.Integrations) != 0 {
		t.Fatalf("explicit empty configuration failed: %v", err)
	}
}

func TestConfigDocumentLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cfg")
	const valid = "integrations: []\n#"
	if err := os.WriteFile(file, []byte(valid+strings.Repeat("a", configfile.MaxSize+1-len(valid))), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(file); err == nil || !strings.Contains(err.Error(), "16 MiB") {
		t.Fatalf("expected a size error, got %v", err)
	}
}

func TestConfigAllowsNullInPluginData(t *testing.T) {
	file := writeTempFile(t, `integrations:
- name: service
  destination: https://example.org
  outgoing_auth:
  - type: custom
    params: {optional: null}`)
	defer os.Remove(file)
	if _, err := loadConfig(file); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(t.TempDir()); err == nil {
		t.Fatal("accepted a directory")
	}
}

func TestValidateAliasedConfiguration(t *testing.T) {
	for _, data := range []string{"[]", "[null]"} {
		file := writeTempFile(t, `integrations:
- name: service
  destination: https://example.org
  outgoing_auth:
  - type: custom
    params: {list: &list `+data+`}
  incoming_auth: *list
- name: other
  destination: https://example.org
  incoming_auth: *list`)
		defer os.Remove(file)
		if _, err := loadConfig(file); (err != nil) != (data == "[null]") {
			t.Fatalf("aliased list %s, error %v", data, err)
		}
	}
}

func TestConfigurationYAMLErrorsOmitValues(t *testing.T) {
	file := writeTempFile(t, "integrations:\n  - name: example\n    in_rate_limit: private\n")
	defer os.Remove(file)
	_, err := loadConfig(file)
	if err == nil || !strings.Contains(err.Error(), "line 3") || strings.Contains(err.Error(), "private") {
		t.Fatalf("expected line number without the scalar value, got %v", err)
	}
}

func TestUpstreamTLSConfig(t *testing.T) {
	for _, config := range []string{
		"destination: https://example.org\n    tls_insecure_skip_verify: true",
		"destination: wss://example.org\n    tls_insecure_skip_verify: true",
		"destination: ws://example.org\n    tls_ca: env:UPSTREAM_CA",
		"destination: http://example.org\n    tls_ca: env:UPSTREAM_CA",
	} {
		file := writeTempFile(t, "integrations:\n  - name: upstream\n    "+config+"\n")
		defer os.Remove(file)
		if _, err := loadConfig(file); err == nil {
			t.Errorf("accepted incompatible upstream trust settings: %s", config)
		}
	}
}
