package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func resetDenylistState() {
	denylists.Lock()
	denylists.m = make(map[string]map[string][]CallRule)
	denylists.Unlock()
}

// A reload changes process-wide flags. Restore the values even on failure
// so tests can run in any order or be repeated in the same process.
func preserveReloadPaths(t *testing.T) {
	t.Helper()
	cfg, al, dl := *configFile, *allowlistFile, *denylistFile
	t.Cleanup(func() {
		*configFile, *allowlistFile, *denylistFile = cfg, al, dl
	})
}

func writeEmptyDenylist(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

func TestReloadAllowlistStale(t *testing.T) {
	preserveReloadPaths(t)
	// reset global state
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if _, err := alFile.WriteString(al); err != nil {
		t.Fatal(err)
	}
	alFile.Close()

	if err := flag.Set("config", cfgFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", alFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("denylist", writeEmptyDenylist(t)); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}

	allowlists.RLock()
	_, ok := allowlists.m["test"]["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry missing after load")
	}

	// corrupt allowlist file
	if err := os.WriteFile(alFile.Name(), []byte("{"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err != nil {
		t.Fatalf("reload with bad allowlist returned error: %v", err)
	}

	allowlists.RLock()
	_, ok = allowlists.m["test"]["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry lost after failed reload")
	}
}

func TestReloadClearsSecretCache(t *testing.T) {
	preserveReloadPaths(t)
	// reset global state
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := flag.Set("config", cfgFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", alFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("denylist", writeEmptyDenylist(t)); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CACHE_RELOAD_SECRET", "first")
	if _, err := secrets.LoadSecret(context.Background(), "env:CACHE_RELOAD_SECRET"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CACHE_RELOAD_SECRET", "second")
	if val, err := secrets.LoadSecret(context.Background(), "env:CACHE_RELOAD_SECRET"); err != nil {
		t.Fatal(err)
	} else if val != "first" {
		t.Fatalf("expected cached 'first', got %s", val)
	}

	if err := reload(); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	val, err := secrets.LoadSecret(context.Background(), "env:CACHE_RELOAD_SECRET")
	if err != nil {
		t.Fatalf("unexpected error after reload: %v", err)
	}
	if val != "second" {
		t.Fatalf("expected 'second' after reload, got %s", val)
	}
}

func TestReloadMissingConfig(t *testing.T) {
	oldCfg := *configFile
	oldDL := *denylistFile
	t.Cleanup(func() {
		flag.Set("config", oldCfg)
		flag.Set("denylist", oldDL)
	})
	resetDenylistState()
	flag.Set("config", "nonexistent.yaml")
	flag.Set("denylist", writeEmptyDenylist(t))
	if err := reload(); err == nil {
		t.Fatal("expected error for missing config")
	}
}

func TestReloadMultipleIntegrationsRemainDistinct(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"one","destination":"http://one.example.com"},{"name":"two","destination":"http://two.example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := flag.Set("config", cfgFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", alFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("denylist", writeEmptyDenylist(t)); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	one, ok := GetIntegration("one")
	if !ok {
		t.Fatal("integration one not loaded")
	}
	two, ok := GetIntegration("two")
	if !ok {
		t.Fatal("integration two not loaded")
	}
	if one == two {
		t.Fatal("integrations alias the same pointer")
	}
	if one.Destination == two.Destination {
		t.Fatalf("expected distinct destinations, got one=%q two=%q", one.Destination, two.Destination)
	}
}

func TestReloadIntegrationError(t *testing.T) {
	preserveReloadPaths(t)
	// reset global state
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	// add a valid integration that should survive the failed reload
	base := &Integration{Name: "base", Destination: "http://example.com"}
	if err := AddIntegration(base); err != nil {
		t.Fatalf("setup base integration: %v", err)
	}
	t.Cleanup(func() { base.inLimiter.Stop(); base.outLimiter.Stop() })

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"bad","destination":"://"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))
	if err := reload(); err == nil {
		t.Fatal("expected integration error")
	}

	if _, ok := GetIntegration("base"); !ok {
		t.Fatal("existing integration lost after failed reload")
	}
}

func TestReloadPrepareIntegrationFailureRollsBack(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"first","destination":"http://example.com"},{"name":"second","destination":"http://example.org"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))

	oldParseURL := parseURL
	calls := 0
	parseURL = func(raw string) (*url.URL, error) {
		calls++
		if calls == 2 {
			return nil, fmt.Errorf("parse boom")
		}
		return oldParseURL(raw)
	}
	defer func() { parseURL = oldParseURL }()

	err = reload()
	if err == nil || !strings.Contains(err.Error(), "parse boom") {
		t.Fatalf("expected prepareIntegration error, got %v", err)
	}

	integrations.RLock()
	if len(integrations.m) != 0 {
		integrations.RUnlock()
		t.Fatalf("expected integrations to remain empty, got %d", len(integrations.m))
	}
	integrations.RUnlock()
}

func TestReloadDenylistLoadError(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	denylists.Lock()
	denylists.m["integration"] = map[string][]CallRule{"caller": {{}}}
	denylists.Unlock()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dlFile.Name())
	if err := os.WriteFile(dlFile.Name(), []byte("{"), 0644); err != nil {
		t.Fatal(err)
	}

	var buf strings.Builder
	oldLogger := logger
	logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() { logger = oldLogger })

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())

	if err := reload(); err != nil {
		t.Fatalf("reload should not fail on denylist decode error: %v", err)
	}

	if !strings.Contains(buf.String(), "failed to load denylist") {
		t.Fatalf("expected denylist load error to be logged, got %q", buf.String())
	}

	denylists.RLock()
	callers, ok := denylists.m["integration"]["caller"]
	denylists.RUnlock()
	if !ok || len(callers) == 0 {
		t.Fatal("existing denylist entries should be preserved on load error")
	}
}

func TestReloadInvalidAllowlist(t *testing.T) {
	preserveReloadPaths(t)
	// reset global state
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a"},{"id":"a"}]}]`
	if err := os.WriteFile(alFile.Name(), []byte(al), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))
	if err := reload(); err == nil {
		t.Fatal("expected allowlist validation error")
	}
}

func TestReloadInvalidAllowlistKeepsExistingIntegrations(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	base := &Integration{Name: "base", Destination: "http://example.com"}
	if err := AddIntegration(base); err != nil {
		t.Fatalf("setup base integration: %v", err)
	}
	t.Cleanup(func() {
		for _, i := range ListIntegrations() {
			i.inLimiter.Stop()
			i.outLimiter.Stop()
		}
	})

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a"},{"id":"a"}]}]`
	if err := os.WriteFile(alFile.Name(), []byte(al), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))

	if err := reload(); err == nil {
		t.Fatal("expected allowlist validation error")
	}
	if _, ok := GetIntegration("base"); !ok {
		t.Fatal("existing integration lost after failed reload")
	}
	if _, ok := GetIntegration("test"); ok {
		t.Fatal("new integration should not be loaded after failed reload")
	}
}

func TestReloadInvalidDenylist(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dlFile.Name())
	dl := `[{"integration":"test","callers":[{"id":"*","rules":[{"path":"/a","methods":{"GET":{},"get":{}}}]}]}]`
	if err := os.WriteFile(dlFile.Name(), []byte(dl), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())
	if err := reload(); err == nil {
		t.Fatal("expected denylist validation error")
	}
}

func TestReloadInvalidDenylistRestoresPreviousState(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	base := &Integration{Name: "base", Destination: "http://example.com"}
	if err := AddIntegration(base); err != nil {
		t.Fatalf("setup base integration: %v", err)
	}
	if err := SetAllowlist("base", []CallerConfig{{
		ID: "*",
		Rules: []CallRule{{
			Path:    "/base",
			Methods: map[string]RequestConstraint{"GET": {}},
		}},
	}}); err != nil {
		t.Fatalf("setup base allowlist: %v", err)
	}
	t.Cleanup(func() {
		for _, i := range ListIntegrations() {
			i.inLimiter.Stop()
			i.outLimiter.Stop()
		}
	})

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if err := os.WriteFile(alFile.Name(), []byte(al), 0644); err != nil {
		t.Fatal(err)
	}

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dlFile.Name())
	dl := `[{"integration":"test","callers":[{"id":"*","rules":[{"path":"/a","methods":{"GET":{},"get":{}}}]}]}]`
	if err := os.WriteFile(dlFile.Name(), []byte(dl), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())

	if err := reload(); err == nil {
		t.Fatal("expected denylist validation error")
	}
	if _, ok := GetIntegration("base"); !ok {
		t.Fatal("existing integration lost after failed reload")
	}
	if _, ok := GetIntegration("test"); ok {
		t.Fatal("new integration should not be loaded after failed reload")
	}

	allowlists.RLock()
	_, haveBaseAllowlist := allowlists.m["base"]
	_, haveTestAllowlist := allowlists.m["test"]
	allowlists.RUnlock()
	if !haveBaseAllowlist {
		t.Fatal("existing allowlist lost after failed reload")
	}
	if haveTestAllowlist {
		t.Fatal("new allowlist should not remain after failed reload")
	}
}

func TestReloadDenylistMissing(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dlPath := dlFile.Name()
	if err := os.WriteFile(dlPath, []byte(`[{"integration":"test","callers":[{"id":"*","rules":[{"path":"/x","methods":{"GET":{}}}]}]}]`), 0644); err != nil {
		t.Fatal(err)
	}
	dlFile.Close()
	defer os.Remove(dlPath)

	if err := flag.Set("config", cfgFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", alFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("denylist", dlPath); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}

	denylists.RLock()
	_, ok := denylists.m["test"]
	denylists.RUnlock()
	if !ok {
		t.Fatal("denylist entry missing after load")
	}

	os.Remove(dlPath)

	if err := reload(); err != nil {
		t.Fatalf("reload returned error: %v", err)
	}

	denylists.RLock()
	_, ok = denylists.m["test"]
	denylists.RUnlock()
	if !ok {
		t.Fatal("denylist entry lost after missing file reload")
	}
}

func TestReloadSetDenylistError(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dlFile.Name())
	if err := os.WriteFile(dlFile.Name(), []byte(`[{"integration":"test","callers":[{"id":"*","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())

	old := buildDenylistForReload
	buildDenylistForReload = func(string, []DenylistCaller) (map[string][]CallRule, error) {
		return nil, fmt.Errorf("boom")
	}
	defer func() { buildDenylistForReload = old }()

	err = reload()
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom error, got %v", err)
	}

	if _, ok := GetIntegration("test"); ok {
		t.Fatal("integration should not be loaded on denylist error")
	}
	denylists.RLock()
	_, ok := denylists.m["test"]
	denylists.RUnlock()
	if ok {
		t.Fatal("denylist should not be set on error")
	}

	for _, i := range ListIntegrations() {
		t.Cleanup(i.inLimiter.Stop)
		t.Cleanup(i.outLimiter.Stop)
	}
}

func TestReloadSetDenylistErrorRestoresExistingState(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	base := &Integration{Name: "base", Destination: "http://example.com"}
	if err := AddIntegration(base); err != nil {
		t.Fatalf("setup base integration: %v", err)
	}
	if err := SetAllowlist("base", []CallerConfig{{
		ID: "*",
		Rules: []CallRule{{
			Path:    "/base",
			Methods: map[string]RequestConstraint{"GET": {}},
		}},
	}}); err != nil {
		t.Fatalf("setup base allowlist: %v", err)
	}
	if err := SetDenylist("base", []DenylistCaller{{
		ID: "*",
		Rules: []CallRule{{
			Path:    "/blocked",
			Methods: map[string]RequestConstraint{"GET": {}},
		}},
	}}); err != nil {
		t.Fatalf("setup base denylist: %v", err)
	}
	t.Cleanup(func() {
		for _, i := range ListIntegrations() {
			i.inLimiter.Stop()
			i.outLimiter.Stop()
		}
	})

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if _, err := alFile.WriteString(al); err != nil {
		t.Fatal(err)
	}
	alFile.Close()

	dlFile, err := os.CreateTemp("", "dl*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dlFile.Name())
	dl := `[{"integration":"test","callers":[{"id":"*","rules":[{"path":"/blocked","methods":{"GET":{}}}]}]}]`
	if _, err := dlFile.WriteString(dl); err != nil {
		t.Fatal(err)
	}
	dlFile.Close()

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())

	old := buildDenylistForReload
	buildDenylistForReload = func(string, []DenylistCaller) (map[string][]CallRule, error) {
		allowlists.RLock()
		_, haveBaseAllowlist := allowlists.m["base"]
		_, haveTestAllowlist := allowlists.m["test"]
		allowlists.RUnlock()
		if !haveBaseAllowlist {
			t.Fatal("existing allowlist changed before denylist error")
		}
		if haveTestAllowlist {
			t.Fatal("new allowlist published before denylist error")
		}
		return nil, fmt.Errorf("boom")
	}
	defer func() { buildDenylistForReload = old }()

	err = reload()
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom error, got %v", err)
	}

	if _, ok := GetIntegration("base"); !ok {
		t.Fatal("existing integration lost after failed reload")
	}
	if _, ok := GetIntegration("test"); ok {
		t.Fatal("new integration should not be loaded on denylist error")
	}

	allowlists.RLock()
	_, haveBaseAllowlist := allowlists.m["base"]
	_, haveTestAllowlist := allowlists.m["test"]
	allowlists.RUnlock()
	if !haveBaseAllowlist {
		t.Fatal("existing allowlist lost after failed reload")
	}
	if haveTestAllowlist {
		t.Fatal("new allowlist should not remain after failed reload")
	}

	denylists.RLock()
	_, haveBaseDenylist := denylists.m["base"]
	_, haveTestDenylist := denylists.m["test"]
	denylists.RUnlock()
	if !haveBaseDenylist {
		t.Fatal("existing denylist lost after failed reload")
	}
	if haveTestDenylist {
		t.Fatal("new denylist should not remain after failed reload")
	}
}

func TestReloadAllowlistMissing(t *testing.T) {
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	oldCfg := *configFile
	oldAL := *allowlistFile
	oldDL := *denylistFile
	t.Cleanup(func() {
		flag.Set("config", oldCfg)
		flag.Set("allowlist", oldAL)
		flag.Set("denylist", oldDL)
	})

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if _, err := alFile.WriteString(al); err != nil {
		t.Fatal(err)
	}
	alFile.Close()

	if err := flag.Set("config", cfgFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", alFile.Name()); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("denylist", writeEmptyDenylist(t)); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err != nil {
		t.Fatalf("initial reload failed: %v", err)
	}

	allowlists.RLock()
	_, ok := allowlists.m["test"]["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry missing after load")
	}

	os.Remove(alFile.Name())

	if err := reload(); err != nil {
		t.Fatalf("reload returned error: %v", err)
	}

	allowlists.RLock()
	_, ok = allowlists.m["test"]["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry lost after missing file reload")
	}
}

func TestReloadDuplicateIntegration(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"dup","destination":"http://example.com"},{"name":"dup","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	if err := os.WriteFile(alFile.Name(), []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))

	err = reload()
	if err == nil {
		t.Fatal("expected duplicate integration error")
	}
	if len(ListIntegrations()) != 0 {
		t.Fatal("integration map should remain empty on failure")
	}
}

func TestReloadRemoteSources(t *testing.T) {
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfg := `{"integrations":[{"name":"remote","destination":"http://example.com"}]}`
	al := `[]`
	dl := `[]`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cfg":
			w.Write([]byte(cfg))
		case "/al":
			w.Write([]byte(al))
		default:
			w.Write([]byte(dl))
		}
	}))
	defer srv.Close()

	oldCfgURL, oldALURL, oldDLURL := *configURL, *allowlistURL, *denylistURL
	t.Cleanup(func() {
		flag.Set("config-url", oldCfgURL)
		flag.Set("allowlist-url", oldALURL)
		flag.Set("denylist-url", oldDLURL)
	})
	flag.Set("config-url", srv.URL+"/cfg")
	flag.Set("allowlist-url", srv.URL+"/al")
	flag.Set("denylist-url", srv.URL+"/dl")

	if err := reload(); err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if _, ok := GetIntegration("remote"); !ok {
		t.Fatal("remote integration not loaded")
	}
}

func TestReloadSetAllowlistError(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if _, err := alFile.WriteString(al); err != nil {
		t.Fatal(err)
	}
	alFile.Close()

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))

	old := buildAllowlistForReload
	buildAllowlistForReload = func(string, []CallerConfig) (map[string]CallerConfig, error) {
		return nil, fmt.Errorf("boom")
	}
	defer func() { buildAllowlistForReload = old }()

	err = reload()
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom error, got %v", err)
	}

	if _, ok := GetIntegration("test"); ok {
		t.Fatal("integration should not be loaded on allowlist error")
	}
	allowlists.RLock()
	_, ok := allowlists.m["test"]
	allowlists.RUnlock()
	if ok {
		t.Fatal("allowlist should not be set on error")
	}

	for _, i := range ListIntegrations() {
		t.Cleanup(i.inLimiter.Stop)
		t.Cleanup(i.outLimiter.Stop)
	}
}

func TestReloadSetAllowlistErrorRestoresExistingState(t *testing.T) {
	preserveReloadPaths(t)
	integrations.Lock()
	integrations.m = make(map[string]*Integration)
	integrations.Unlock()
	allowlists.Lock()
	allowlists.m = make(map[string]map[string]CallerConfig)
	allowlists.Unlock()
	resetDenylistState()

	base := &Integration{Name: "base", Destination: "http://example.com"}
	if err := AddIntegration(base); err != nil {
		t.Fatalf("setup base integration: %v", err)
	}
	if err := SetAllowlist("base", []CallerConfig{{
		ID: "*",
		Rules: []CallRule{{
			Path:    "/base",
			Methods: map[string]RequestConstraint{"GET": {}},
		}},
	}}); err != nil {
		t.Fatalf("setup base allowlist: %v", err)
	}
	t.Cleanup(func() {
		for _, i := range ListIntegrations() {
			i.inLimiter.Stop()
			i.outLimiter.Stop()
		}
	})

	cfgFile, err := os.CreateTemp("", "cfg*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(cfgFile.Name())
	cfg := `{"integrations":[{"name":"test","destination":"http://example.com"}]}`
	if _, err := cfgFile.WriteString(cfg); err != nil {
		t.Fatal(err)
	}
	cfgFile.Close()

	alFile, err := os.CreateTemp("", "al*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(alFile.Name())
	al := `[{"integration":"test","callers":[{"id":"a","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	if _, err := alFile.WriteString(al); err != nil {
		t.Fatal(err)
	}
	alFile.Close()

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", writeEmptyDenylist(t))

	old := buildAllowlistForReload
	buildAllowlistForReload = func(string, []CallerConfig) (map[string]CallerConfig, error) {
		allowlists.RLock()
		_, haveBaseAllowlist := allowlists.m["base"]
		_, haveTestAllowlist := allowlists.m["test"]
		allowlists.RUnlock()
		if !haveBaseAllowlist {
			t.Fatal("existing allowlist changed before allowlist error")
		}
		if haveTestAllowlist {
			t.Fatal("new allowlist published before allowlist error")
		}
		return nil, fmt.Errorf("boom")
	}
	defer func() { buildAllowlistForReload = old }()

	err = reload()
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom error, got %v", err)
	}

	if _, ok := GetIntegration("base"); !ok {
		t.Fatal("existing integration lost after failed reload")
	}
	if _, ok := GetIntegration("test"); ok {
		t.Fatal("new integration should not be loaded on allowlist error")
	}

	allowlists.RLock()
	_, haveBaseAllowlist := allowlists.m["base"]
	_, haveTestAllowlist := allowlists.m["test"]
	allowlists.RUnlock()
	if !haveBaseAllowlist {
		t.Fatal("existing allowlist lost after failed reload")
	}
	if haveTestAllowlist {
		t.Fatal("new allowlist should not remain after failed reload")
	}
}

func TestReloadRedactsConfigURLSecretsOnFailure(t *testing.T) {
	oldCfgURL := *configURL
	oldCfg := *configFile
	t.Cleanup(func() {
		flag.Set("config-url", oldCfgURL)
		flag.Set("config", oldCfg)
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"integrations":[{"destination":"http://example.com"}]}`))
	}))
	defer srv.Close()

	if err := flag.Set("config-url", srv.URL+"/cfg?token=signed"); err != nil {
		t.Fatal(err)
	}

	err := reload()
	if err == nil {
		t.Fatal("expected reload to fail")
	}

	msg := err.Error()
	if strings.Contains(msg, "token=signed") {
		t.Fatalf("expected reload error to redact secrets, got %q", msg)
	}
	if !strings.Contains(msg, "/cfg?REDACTED") {
		t.Fatalf("expected reload error to include redacted source context, got %q", msg)
	}
	if !strings.Contains(msg, "missing name") {
		t.Fatalf("expected validation error details, got %q", msg)
	}
}
