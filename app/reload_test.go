package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func resetDenylistState() {
	denylists.Lock()
	denylists.m = make(policies)
	denylists.Unlock()
}

// A reload changes process-wide flags. Restore the values even on failure
// so tests can run in any order or be repeated in the same process.
func preserveReloadPaths(t testing.TB) {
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
	allowlists.m = make(policies)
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
	_, ok := allowlists.m["test"].named["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry missing after load")
	}

	// corrupt allowlist file
	if err := os.WriteFile(alFile.Name(), []byte("{"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := reload(); err == nil || !strings.Contains(err.Error(), "failed to load allowlist") {
		t.Fatalf("expected an allowlist decode error, got %v", err)
	}

	allowlists.RLock()
	_, ok = allowlists.m["test"].named["a"]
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	if err == nil || !strings.Contains(err.Error(), "invalid destination URL") || strings.Contains(err.Error(), "parse boom") {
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
	allowlists.m = make(policies)
	allowlists.Unlock()
	resetDenylistState()

	if err := SetDenylist("integration", []DenylistCaller{{ID: "caller", Rules: []CallRule{{Path: "/", Methods: map[string]RequestConstraint{"GET": {}}}}}}); err != nil {
		t.Fatal(err)
	}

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

	flag.Set("config", cfgFile.Name())
	flag.Set("allowlist", alFile.Name())
	flag.Set("denylist", dlFile.Name())

	if err := reload(); err == nil || !strings.Contains(err.Error(), "failed to load denylist") {
		t.Fatalf("expected a denylist decode error, got %v", err)
	}
	if _, ok := GetIntegration("test"); ok {
		t.Fatal("new integration was published after a denylist failure")
	}

	denylists.RLock()
	caller, ok := denylists.m["integration"].named["caller"]
	denylists.RUnlock()
	if !ok || len(caller.Rules) == 0 {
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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

	if err := reload(); err == nil || !strings.Contains(err.Error(), "failed to load denylist") {
		t.Fatalf("expected missing denylist to abort reload, got %v", err)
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
	allowlists.m = make(policies)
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
	buildDenylistForReload = func(string, []DenylistCaller) (*policy, error) {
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
	allowlists.m = make(policies)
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
	buildDenylistForReload = func(string, []DenylistCaller) (*policy, error) {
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
	allowlists.m = make(policies)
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
	_, ok := allowlists.m["test"].named["a"]
	allowlists.RUnlock()
	if !ok {
		t.Fatal("allowlist entry missing after load")
	}

	os.Remove(alFile.Name())

	if err := reload(); err == nil || !strings.Contains(err.Error(), "failed to load allowlist") {
		t.Fatalf("expected missing allowlist to abort reload, got %v", err)
	}

	allowlists.RLock()
	_, ok = allowlists.m["test"].named["a"]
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	allowlists.m = make(policies)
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
	buildAllowlistForReload = func(string, []CallerConfig) (*policy, error) {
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
	allowlists.m = make(policies)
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
	buildAllowlistForReload = func(string, []CallerConfig) (*policy, error) {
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
	if !strings.Contains(msg, srv.URL) || strings.Contains(msg, "/cfg") {
		t.Fatalf("expected reload error to include redacted source context, got %q", msg)
	}
	if !strings.Contains(msg, "missing name") {
		t.Fatalf("expected validation error details, got %q", msg)
	}
}

func TestReloadPolicySnapshot(t *testing.T) {
	preserveReloadPaths(t)
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		file := dir + "/" + name
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	const route = `{"integrations":[{"name":"snapshot","destination":"http://example.com","in_rate_limit":1}]}`
	const policy = `[{"integration":"snapshot","callers":[{"id":"*","rules":[{"path":"/","methods":{"GET":{}}}]}]}]`
	*configFile = write("config", route)
	*allowlistFile = write("allow", policy)
	*denylistFile = write("deny", policy)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if i, ok := GetIntegration("snapshot"); ok {
			i.stop()
		}
	})
	before := configForRequest("snapshot")
	if !before.integration.inLimiter.Allow("key") {
		t.Fatal("first request exceeded the limit")
	}
	t.Setenv("SNAPSHOT_SECRET", "first")
	if _, err := secrets.LoadSecret(context.Background(), "env:SNAPSHOT_SECRET"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SNAPSHOT_SECRET", "second")
	write("config", strings.Replace(route, "example.com", "example.org", 1))
	write("allow", "[]")
	for _, invalid := range []string{
		"", "# interrupted write", "null", "-", "[null]", "[{integration: snapshot, callers: [null]}]",
		"[]\n---\n[]", "[]\n---\n[", "[{integration: snapshot}]", "[{integration: old, callers: []}]",
		"[{integration: 'snapshot ', callers: []}]",
		strings.Replace(policy, `"GET":{}`, `"GET":{"query":{"params":[null]}}`, 1),
		strings.Replace(policy, `"GET":{}`, `"GET":{"headers":{"body":null}}`, 1),
		strings.Replace(policy, `"GET":{}`, `"GET":{"body":null}`, 1),
	} {
		write("deny", invalid)
		if err := reload(); err == nil {
			t.Fatalf("accepted invalid denylist %q", invalid)
		}
		after := configForRequest("snapshot")
		if after.integration != before.integration || len(after.allow.entries()) != 1 || len(after.deny.entries()) != 1 || after.integration.inLimiter.Allow("key") {
			t.Fatalf("failed reload changed active state for %q", invalid)
		}
		if val, err := secrets.LoadSecret(context.Background(), "env:SNAPSHOT_SECRET"); err != nil || val != "first" {
			t.Fatal("failed reload changed the secret cache")
		}
	}
	write("deny", "[]")
	write("allow", "[{integration: wrong, callers: []}]")
	if err := reload(); err == nil || !strings.Contains(err.Error(), "unknown integration") {
		t.Fatalf("expected an unknown integration error, got %v", err)
	}
	write("allow", "[{integration: SNAPSHOT, callers: []}]")
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://snapshot/", nil)
	w := httptest.NewRecorder()
	proxyHandler(w, req)
	if w.Code != http.StatusForbidden || w.Header().Get("X-AT-Error-Reason") != "no allowlist match" {
		t.Fatalf("empty caller list must deny access, got %d %v", w.Code, w.Header())
	}
	write("allow", "[]")
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	final := configForRequest("snapshot")
	if final.integration.Destination != "http://example.org" || final.allow != nil || final.deny != nil {
		t.Fatal("explicit clearing of the policies did not take effect")
	}
}

func TestPolicyFileSelection(t *testing.T) {
	old := flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	t.Cleanup(func() { flag.CommandLine = old })
	file := t.TempDir() + "/allowlist.yaml"
	flag.String("allowlist", file, "")
	flag.Bool("unrelated", false, "")
	if err := flag.Set("unrelated", "true"); err != nil {
		t.Fatal(err)
	}
	if entries, err := loadPolicy("allowlist", file, "", false, loadAllowlists); err != nil || entries != nil {
		t.Fatalf("implicit missing policy should be optional: %v", err)
	}
	if _, err := loadPolicy("allowlist", file, "", true, loadAllowlists); !os.IsNotExist(err) {
		t.Fatalf("a previously loaded default file is required: %v", err)
	}
	if err := os.Symlink(file+".missing", file); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicy("allowlist", file, "", false, loadAllowlists); !os.IsNotExist(err) {
		t.Fatalf("a broken link is a load error: %v", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := flag.Set("allowlist", file); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicy("allowlist", file, "", false, loadAllowlists); !os.IsNotExist(err) {
		t.Fatalf("an explicit path is required even when it matches the default: %v", err)
	}
	if entries, err := loadPolicy("allowlist", "", "", false, loadAllowlists); err != nil || entries != nil {
		t.Fatalf("an explicitly disabled policy should be optional: %v", err)
	}
}

func TestReloadRemotePolicyFailure(t *testing.T) {
	preserveReloadPaths(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	old := *allowlistURL
	t.Cleanup(func() { *allowlistURL = old })
	*configFile = writeTempFile(t, "integrations: []")
	defer os.Remove(*configFile)
	*allowlistURL = srv.URL + "/rules?token=private"
	*allowlistFile = writeEmptyDenylist(t)
	if err := reload(); err == nil || !strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "private") {
		t.Fatalf("expected redacted remote error even with a valid local fallback: %v", err)
	}
}

func TestReloadRequiresURLsForRemoteFlags(t *testing.T) {
	for _, target := range []*string{configURL, allowlistURL, denylistURL} {
		old := *target
		*target = "missing-url?token=private"
		err := reload()
		*target = old
		if err == nil || !strings.Contains(err.Error(), "requires a URL") || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid remote flag: %v", err)
		}
	}
}

func TestReloadRequiresClientCAForIncomingMTLS(t *testing.T) {
	preserveReloadPaths(t)
	old := *clientCA
	t.Cleanup(func() { *clientCA = old })
	*clientCA = ""
	*configFile = t.TempDir() + "/config.yaml"
	*allowlistFile = writeEmptyDenylist(t)
	*denylistFile = writeEmptyDenylist(t)
	for _, plugin := range []string{
		`{"type":"mtls"}`,
		`{"type":"jwt","params":{"secrets":["env:JWT"],"algorithm":"HS256","require_certificate_binding":true}}`,
		`{"type":"oauth2","params":{"client_id":"app","client_secret":"env:SECRET","introspection_url":"https://issuer.example/introspect","require_certificate_binding":true}}`,
	} {
		data := fmt.Sprintf(`{"integrations":[{"name":"private","destination":"https://example.org","incoming_auth":[%s]}]}`, plugin)
		if err := os.WriteFile(*configFile, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := reload(); err == nil || !strings.Contains(err.Error(), "-client-ca") {
			t.Fatalf("expected a client CA error, got %v", err)
		}
	}
}

func TestReloadPreservesRateWindows(t *testing.T) {
	preserveReloadPaths(t)
	dir := t.TempDir()
	*configFile = dir + "/config"
	*allowlistFile = writeEmptyDenylist(t)
	*denylistFile = writeEmptyDenylist(t)
	defer DeleteIntegration("quota")
	load := func(in int, strategy, window string) *Integration {
		t.Helper()
		cfg := fmt.Sprintf(`{"integrations":[{"name":"quota","destination":"https://example.org","in_rate_limit":%d,"out_rate_limit":1,"rate_limit_strategy":%q,"rate_limit_window":%q}]}`, in, strategy, window)
		if err := os.WriteFile(*configFile, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		if err := reload(); err != nil {
			t.Fatal(err)
		}
		return configForRequest("quota").integration
	}
	for _, strategy := range []string{"fixed_window", "token_bucket", "leaky_bucket"} {
		t.Run(strategy, func(t *testing.T) {
			first := load(1, strategy, "1m")
			if !first.inLimiter.Allow("client") || !first.outLimiter.Allow("quota") {
				t.Fatal("first request denied")
			}
			next := load(1, strategy, "60s")
			if next == first || next.inLimiter.Allow("client") || next.outLimiter.Allow("quota") {
				t.Fatal("reload reset active window")
			}
			if !next.inLimiter.Allow("another") || first.inLimiter.Allow("another") {
				t.Fatal("in-flight and new requests must share counters")
			}
			if next.inLimiter.RetryAfter("client") <= 0 || next.outLimiter.RetryAfter("quota") <= 0 {
				t.Fatal("lost retry interval")
			}
			changed := load(2, strategy, "60s")
			if !changed.inLimiter.Allow("client") || !changed.inLimiter.Allow("client") || changed.inLimiter.Allow("client") || changed.outLimiter.Allow("quota") {
				t.Fatal("only the changed limit should reset")
			}
			if !next.inLimiter.stopped.Load() {
				t.Fatal("superseded limiter not stopped")
			}
			if next.outLimiter.stopped.Load() {
				t.Fatal("active limiter stopped")
			}
			longer := load(2, strategy, "2m")
			if !longer.inLimiter.Allow("client") || !longer.outLimiter.Allow("quota") {
				t.Fatal("changed window ignored")
			}
			if !next.outLimiter.stopped.Load() {
				t.Fatal("old window stayed active")
			}
		})
	}
}

func TestReloadPrivateUpstreamCA(t *testing.T) {
	preserveReloadPaths(t)
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("missing fixture credential")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	dir := t.TempDir()
	*allowlistFile, *denylistFile, *configFile = dir+"/allow", dir+"/deny", dir+"/config"
	ca := upstreamCARef(t, upstream)
	config := fmt.Sprintf(`integrations:
  - name: private-ca
    destination: %s
    tls_ca: %s
    outgoing_auth:
      - type: token
        params:
          header: Authorization
          prefix: "Bearer "
          secrets: [env:PRIVATE_CA_TEST_TOKEN]
`, upstream.URL, ca)
	t.Setenv("PRIVATE_CA_TEST_TOKEN", "fixture")
	for file, data := range map[string]string{*allowlistFile: "[]", *denylistFile: "[]", *configFile: config} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	defer DeleteIntegration("private-ca")
	request := func(want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		proxyHandler(rec, httptest.NewRequest("GET", "http://private-ca/", nil))
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
	}
	request(204)
	original, err := secrets.LoadSecret(t.Context(), ca)
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(value string) error {
		t.Helper()
		if err := os.WriteFile(strings.TrimPrefix(ca, "file:"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return reload()
	}
	if err := os.Rename(strings.TrimPrefix(ca, "file:"), dir+"/saved-ca"); err != nil {
		t.Fatal(err)
	}
	if err := reload(); err == nil || strings.Contains(err.Error(), strings.TrimPrefix(ca, "file:")) {
		t.Fatalf("missing trust source accepted or disclosed: %v", err)
	}
	request(204)
	if err := rotate("sensitive-invalid-ca"); err == nil || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("invalid bundle was accepted or exposed: %v", err)
	}
	request(204)
	other, _ := generateTLSFiles(t)
	otherCA, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotate(string(otherCA)); err != nil {
		t.Fatal(err)
	}
	request(502)
	if err := rotate(original); err != nil {
		t.Fatal(err)
	}
	request(204)
	if hits.Load() != 4 {
		t.Fatal("credential reached an untrusted destination")
	}
}

// TestSlackExample doubles as the local demo. Load the shipped configuration
// unchanged and pin the upstream connection to a loopback TLS server.
func TestSlackExample(t *testing.T) {
	preserveReloadPaths(t)
	previous := logger
	logger = slog.New(slog.DiscardHandler)
	t.Cleanup(func() { logger = previous })
	*configFile = "../examples/config.yaml"
	*allowlistFile = "../examples/allowlist.yaml"
	*denylistFile = "../examples/denylist.yaml"
	t.Setenv("CALLER_TOKEN", "caller-only")
	t.Setenv("SLACK_TOKEN", "upstream-only")
	t.Cleanup(secrets.ClearCache)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	defer DeleteIntegration("slack")
	i, ok := GetIntegration("slack")
	if !ok {
		t.Fatal("missing example integration")
	}
	const endpoint = "/api/chat.postMessage"
	const result = `{"ok":true,"channel":"C123"}`
	var sent atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		if r.Method != "POST" || r.Host != "slack.com" || r.URL.RequestURI() != endpoint ||
			r.Header.Get("Authorization") != "Bearer upstream-only" || len(r.Header.Values("Authorization")) != 1 ||
			r.Header.Values("X-Auth") != nil || r.Header.Values("X-AT-Int") != nil {
			t.Error("wrong upstream destination or credentials")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"channel":"C123","username":"AuthTranslator","text":"test"}` {
			t.Error("upstream received an unexpected request body")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, result)
	}))
	defer upstream.Close()

	// Keep the URL, host and TLS verification. Use only the test server's
	// socket and trust anchor, even if the machine has an HTTPS proxy.
	tr := i.proxy.Transport.(upstreamTransport).Transport
	tr.Proxy = nil
	tr.TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = upstream.Listener.Addr().(*net.TCPAddr).IP.String()
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
	}
	proxy := httptest.NewServer(http.HandlerFunc(serveRequest))
	defer proxy.Close()
	client := proxy.Client()
	client.Timeout = 5 * time.Second

	fmt.Println("POST", endpoint, "through AuthTranslator to a local Slack stand-in")
	for _, tc := range []struct {
		token, channel, username string
		want                     int
		description              string
	}{
		{"caller-only", "C123", "AuthTranslator", 200, "Allowed. Replaced X-Auth with the upstream bearer token"},
		{"upstream-only", "C123", "AuthTranslator", 401, "Invalid caller token"},
		{"caller-only", "bad-channel", "AuthTranslator", 403, "Blocked channel"},
		{"caller-only", "C123", "other", 403, "Unapproved username"},
	} {
		body := fmt.Sprintf(`{"channel":%q,"username":%q,"text":"test"}`, tc.channel, tc.username)
		r, err := http.NewRequestWithContext(t.Context(), "POST", proxy.URL+endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-AT-Int", "slack")
		r.Header.Set("X-Auth", tc.token)
		r.Header.Set("Authorization", "Bearer caller-supplied")
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.want || (tc.want == 200 && string(data) != result) {
			t.Fatalf("request to %s as %s got %d, want %d and matching response (%v)", tc.channel, tc.username, resp.StatusCode, tc.want, err)
		}
		fmt.Printf("  %d  %s\n", resp.StatusCode, tc.description)
	}
	if sent.Load() != 1 {
		t.Fatalf("sent %d requests upstream, want one", sent.Load())
	}
}

// Hold all inputs local so the benchmark includes parsing, validation and
// publication of the same policy snapshot on every reload.
func installReloadFixture(t testing.TB, callers, denied string) {
	t.Helper()
	preserveReloadPaths(t)
	t.Cleanup(func() {
		if i, ok := GetIntegration("ordersbench"); ok {
			i.stop()
		}
	})
	dir := t.TempDir()
	write := func(file, data string) string {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	*configFile = write("config.yaml", "integrations: [{name: ordersbench, destination: https://orders.example}]\n")
	*allowlistFile = write("allowlist.yaml", "- integration: ordersbench\n  callers:\n"+callers)
	*denylistFile = write("denylist.yaml", denied)
}

func BenchmarkReloadPolicies(b *testing.B) {
	old := logger
	logger = slog.New(slog.DiscardHandler)
	b.Cleanup(func() { logger = old })
	for _, kind := range []string{"body", "capabilities", "allow-and-deny"} {
		b.Run(kind, func(b *testing.B) {
			var policy strings.Builder
			for i := range 1000 {
				fmt.Fprintf(&policy, "  - id: service-%d\n", i)
				switch kind {
				case "body":
					fmt.Fprintf(&policy, "    rules:\n      - path: /orders\n        methods: {POST: {body: {id: %d, price: 1.01, meta: [null, {kind: widget}]}}}\n", i)
				case "capabilities":
					policy.WriteString("    capabilities: [{name: dangerously_allow_full_access}]\n")
				default:
					policy.WriteString("    rules:\n      - path: /orders\n        methods: {GET: {}}\n")
				}
			}
			denied := "[]\n"
			if kind == "allow-and-deny" {
				denied = "- integration: ordersbench\n  callers:\n" + strings.ReplaceAll(policy.String(), "/orders", "/private")
			}
			installReloadFixture(b, policy.String(), denied)
			b.ReportAllocs()
			for b.Loop() {
				if err := reload(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestReloadGeneratesCapabilityOnce(t *testing.T) {
	reg := integrationplugins.AllCapabilities()
	t.Cleanup(func() { delete(reg, "ordersbench") })
	var calls int
	methods := map[string]RequestConstraint{" get ": {}}
	integrationplugins.RegisterCapability("ordersbench", "lookup", integrationplugins.CapabilitySpec{
		Generate: func(map[string]any) ([]CallRule, error) {
			calls++
			return []CallRule{{Path: "/orders", Methods: methods}}, nil
		},
	})
	installReloadFixture(t, "  - id: service\n    capabilities: [{name: lookup}]\n", "[]\n")
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("generated one capability %d times on one reload", calls)
	}
	rules := GetAllowlist("ordersbench")[0].Rules
	if len(rules) != 1 || rules[0].Path != "/orders" || len(rules[0].Segments) != 1 {
		t.Fatal("published a different rule")
	}
	if _, ok := rules[0].Methods["GET"]; !ok {
		t.Fatal("unnormalized method")
	}
	// A generated rule must pass the same checks as a handwritten one.
	// Even with another successful candidate, keep the active set intact.
	before := configForRequest("ordersbench")
	methods = map[string]RequestConstraint{"get": {}, "GET": {Query: map[string][]string{"tier": {"public"}}}}
	if err := reload(); err == nil || !strings.Contains(err.Error(), "duplicate rule") || calls != 2 {
		t.Fatalf("accepted ambiguous generated methods or ran generator more than once: calls=%d err=%v", calls, err)
	}
	after := configForRequest("ordersbench")
	if before.integration != after.integration || !reflect.DeepEqual(before.allow, after.allow) {
		t.Fatal("an invalid capability changed the active snapshot")
	}
}

func TestCheckKeepsActiveConfiguration(t *testing.T) {
	preserveReloadPaths(t)
	*allowlistFile, *denylistFile = "", ""
	*configFile = writeTempFile(t, `integrations:
  - name: check-only
    destination: https://private.example.org
`)
	old, _ := GetIntegration("check-only")
	secrets.ClearCache()
	t.Cleanup(secrets.ClearCache)
	t.Setenv("CHECK_CACHE", "active")
	if _, err := secrets.LoadSecret(t.Context(), "env:CHECK_CACHE"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHECK_CACHE", "changed")
	var out strings.Builder
	if err := checkConfiguration(&out); err != nil || !strings.Contains(out.String(), "check-only") {
		t.Fatalf("check missed staged route: %s %v", out.String(), err)
	}
	if current, _ := GetIntegration("check-only"); current != old {
		t.Fatal("published the configuration under test")
	}
	if got, err := secrets.LoadSecret(t.Context(), "env:CHECK_CACHE"); err != nil || got != "active" {
		t.Fatal("check modified active secret cache")
	}
	*configFile = writeTempFile(t, "integrations: []")
	out.Reset()
	if err := checkConfiguration(&out); err != nil || !strings.Contains(out.String(), "integrations=0") {
		t.Fatal("explicit empty config should be checkable", err)
	}
}

func TestReloadRegexPoliciesAtomically(t *testing.T) {
	const allow = `- integration: ordersbench
  callers:
  - id_regex: 'svc-.*'
    rules: [{path_regex: '/orders/[0-9]+', methods: {GET: {}}}]
`
	const deny = `- integration: ordersbench
  callers:
  - rules: [{path: '/orders/*', methods: {GET: {query_regex: {view: 'internal|restricted'}}}}]
`
	installReloadFixture(t, strings.TrimPrefix(allow, "- integration: ordersbench\n  callers:\n"), deny)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	prev := configForRequest("ordersbench")
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	checkRejected := func() {
		t.Helper()
		if err := reload(); err == nil || !strings.Contains(err.Error(), "regex") || strings.Contains(err.Error(), "hidden[") {
			t.Fatalf("invalid reload: %v", err)
		}
		cfg := configForRequest("ordersbench")
		if cfg.allow != prev.allow || cfg.deny != prev.deny || cfg.integration != prev.integration {
			t.Fatal("partial policy reload")
		}
	}
	write(*allowlistFile, strings.Replace(allow, "svc-.*", "hidden[", 1))
	checkRejected()
	write(*allowlistFile, strings.Replace(allow, "svc-.*", "job-.*", 1))
	write(*denylistFile, strings.Replace(deny, "internal|restricted", "hidden[", 1))
	checkRejected()
	write(*denylistFile, deny)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	next := configForRequest("ordersbench")
	for _, tc := range []struct {
		cfg      requestConfig
		id, view string
		ok       bool
	}{
		{prev, "svc-a", "public", true},
		{next, "svc-a", "public", false},
		{next, "job-a", "public", true},
		{next, "job-a", "restricted", false},
	} {
		r := httptest.NewRequest("GET", "/orders/17?view="+tc.view, nil)
		w := httptest.NewRecorder()
		if got := tc.cfg.authorize(w, r, tc.id); got != tc.ok || !got && w.Code != http.StatusForbidden {
			t.Fatalf("caller %s view %s authorized=%t status=%d", tc.id, tc.view, got, w.Code)
		}
	}
}
