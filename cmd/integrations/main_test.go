package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/cmd/integrations/plugins"
)

type marshalError struct{}

func (marshalError) MarshalYAML() (interface{}, error) {
	return nil, errors.New("marshal failure")
}

func TestAddUpdateDeleteList(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	old := *file
	*file = cfgFile
	t.Cleanup(func() { *file = old })

	// add
	addIntegration(plugins.Integration{Name: "foo"})

	list := captureList(t)
	if len(list) != 1 || list[0] != "foo" {
		t.Fatalf("unexpected list after add: %v", list)
	}

	// update
	updateIntegration(plugins.Integration{Name: "foo", Destination: "https://x"})

	list = captureList(t)
	if len(list) != 1 || list[0] != "foo" {
		t.Fatalf("unexpected list after update: %v", list)
	}

	// delete
	deleteIntegration("foo")

	list = captureList(t)
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %v", list)
	}
}

func TestIntegrationNameNormalization(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	old := *file
	*file = cfgFile
	t.Cleanup(func() { *file = old })

	addIntegration(plugins.Integration{Name: "Foo"})
	list := captureList(t)
	if len(list) != 1 || list[0] != "foo" {
		t.Fatalf("unexpected list after add: %v", list)
	}

	updateIntegration(plugins.Integration{Name: "FOO", Destination: "https://x"})
	list = captureList(t)
	if len(list) != 1 || list[0] != "foo" {
		t.Fatalf("unexpected list after update: %v", list)
	}
}

func captureList(t *testing.T) []string {
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	listIntegrations()
	w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	out := string(data)
	if out == "" {
		return nil
	}
	var res []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		res = append(res, line)
	}
	return res
}

func captureOutput(f func()) string {
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	return string(data)
}

// Helper process for exercising main() in a separate process.
func TestMainHelper(t *testing.T) {
	if os.Getenv("GO_WANT_INTEGRATIONS_HELPER") != "1" {
		return
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			break
		}
	}
	// Recreate flag set so we can parse arguments.
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", "config.yaml", "config file")
	main()
	os.Exit(0)
}

func TestMainUnknownPlugin(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "unknown")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !strings.Contains(string(out), "unknown plugin unknown") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestReadConfigNonexistent(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	list, err := readConfig()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected empty list")
	}
}

func TestReadConfigEmptyFile(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfg, nil, 0644); err != nil {
		t.Fatalf("setup write error: %v", err)
	}
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	if _, err := readConfig(); err == nil {
		t.Fatal("empty configuration must be rejected")
	}
}

func TestReadConfigInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.WriteFile(cfg, []byte(":"), 0644)
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	if _, err := readConfig(); err == nil {
		t.Fatalf("expected error")
	}
}

func TestReadConfigUnknownField(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.WriteFile(cfg, []byte("{foo: 1}"), 0644)
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	if _, err := readConfig(); err == nil {
		t.Fatalf("expected error for unknown field")
	}
}

func TestReadConfigError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.Mkdir(cfg, 0755)
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	if _, err := readConfig(); err == nil {
		t.Fatalf("expected error")
	}
}

func TestWriteConfigError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no", "cfg.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })
	err := writeConfig([]plugins.Integration{{Name: "x"}})
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestWriteConfigMarshalError(t *testing.T) {
	err := writeConfig([]plugins.Integration{{
		Name:         "bad",
		IncomingAuth: []plugins.AuthPluginConfig{{Params: map[string]interface{}{"fail": marshalError{}}}},
	}})
	if err == nil {
		t.Fatalf("expected marshal error")
	}
}

func TestWriteConfigSuccess(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })

	want := []plugins.Integration{{Name: "a"}, {Name: "b"}}
	if err := writeConfig(want); err != nil {
		t.Fatalf("write error: %v", err)
	}
	got, err := readConfig()
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	if len(got) != len(want) || got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("unexpected config: %v", got)
	}
}

func TestUpdateIntegrationAddsNew(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	updateIntegration(plugins.Integration{Name: "n"})
	list, _ := readConfig()
	if len(list) != 1 || list[0].Name != "n" {
		t.Fatalf("unexpected list: %v", list)
	}
}

func TestDeleteIntegration(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })
	writeConfig([]plugins.Integration{{Name: "a"}, {Name: "b"}})
	deleteIntegration("a")
	list, _ := readConfig()
	if len(list) != 1 || list[0].Name != "b" {
		t.Fatalf("unexpected list: %v", list)
	}
}

func TestDeleteIntegrationNotFound(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	old := *file
	*file = cfg
	t.Cleanup(func() { *file = old })

	if err := writeConfig([]plugins.Integration{{Name: "exists"}}); err != nil {
		t.Fatalf("setup write error: %v", err)
	}
	if deleteIntegration("missing") {
		t.Fatal("reported a deletion that never happened")
	}
	list, _ := readConfig()
	if len(list) != 1 || list[0].Name != "exists" {
		t.Fatalf("integration list changed unexpectedly: %v", list)
	}
}

func TestMainMissingArgs(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "delete")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "delete requires integration name") {
		t.Fatalf("unexpected output: %s", out)
	}

	cmd = exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "update")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "update requires plugin name") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestAddIntegrationHelper(t *testing.T) {
	if os.Getenv("GO_WANT_ADDINTEGRATION_HELPER") != "1" {
		return
	}
	cfg := os.Getenv("CFG")
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", cfg, "config file")
	addIntegration(plugins.Integration{Name: "dup"})
	os.Exit(0)
}

func TestAddIntegrationDuplicate(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	old := *file
	*file = cfg
	writeConfig([]plugins.Integration{{Name: "dup"}})
	*file = old

	cmd := exec.Command(os.Args[0], "-test.run=TestAddIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_ADDINTEGRATION_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "already exists") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestAddIntegrationWriteError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sub", "config.yaml")
	cmd := exec.Command(os.Args[0], "-test.run=TestAddIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_ADDINTEGRATION_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestAddIntegrationReadError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.Mkdir(cfg, 0755)
	cmd := exec.Command(os.Args[0], "-test.run=TestAddIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_ADDINTEGRATION_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestUsageOutput(t *testing.T) {
	oldFS := flag.CommandLine
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	buf := &bytes.Buffer{}
	flag.CommandLine.SetOutput(buf)
	file = flag.CommandLine.String("file", "config.yaml", "config file")
	usage()
	if !strings.Contains(buf.String(), "Usage: integrations") || !strings.Contains(buf.String(), "slack") {
		t.Fatalf("unexpected usage output: %s", buf.String())
	}
	flag.CommandLine = oldFS
}

func TestMainListCommand(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	old := *file
	*file = cfg
	writeConfig([]plugins.Integration{{Name: "foo"}})
	*file = old

	oldFS := flag.CommandLine
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	flag.CommandLine.SetOutput(os.Stdout)
	file = flag.CommandLine.String("file", cfg, "config file")
	defer func() { flag.CommandLine = oldFS }()

	orig := os.Args
	os.Args = []string{"integrations", "list"}
	out := captureOutput(main)
	os.Args = orig

	if !strings.Contains(out, "foo") {
		t.Fatalf("list output incorrect: %s", out)
	}
}

func TestMainAddUpdateDeleteFlow(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")

	run := func(args []string) string {
		oldFS := flag.CommandLine
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		flag.CommandLine.SetOutput(os.Stdout)
		file = flag.CommandLine.String("file", cfg, "config file")
		orig := os.Args
		os.Args = append([]string{"integrations"}, args...)
		out := captureOutput(main)
		os.Args = orig
		flag.CommandLine = oldFS
		return out
	}

	run([]string{"slack", "-help"})
	run([]string{"rotate", "-help"})
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatal("help wrote configuration")
	}
	run([]string{"slack", "-name", "s", "-token", "env:T", "-signing-secret", "env:SS"})
	out := run([]string{"list"})
	if !strings.Contains(out, "s") {
		t.Fatalf("add/list failed: %s", out)
	}

	run([]string{"update", "slack", "-name", "s", "-token", "env:T2", "-signing-secret", "env:SS2"})
	out = run([]string{"rotate", "-name", "S", "-from", "env:T2", "-to", "file:/run/next"})
	if !strings.Contains(out, "Updated 1 secret reference on s") || strings.Contains(out, "env:") || strings.Contains(out, "file:") {
		t.Errorf("unexpected rotation output %q", out)
	}
	run([]string{"delete", "s"})
	out = run([]string{"list"})
	if strings.TrimSpace(out) != "" {
		t.Fatalf("expected empty list, got %s", out)
	}
}

func TestDeleteIntegrationHelper(t *testing.T) {
	if os.Getenv("GO_WANT_DELETE_HELPER") != "1" {
		return
	}
	cfg := os.Getenv("CFG")
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", cfg, "config file")
	deleteIntegration("foo")
	os.Exit(0)
}

func TestDeleteIntegrationWriteError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("integrations: [{name: foo}]\n"), 0400); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestDeleteIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_DELETE_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestDeleteIntegrationReadError(t *testing.T) {
	dir := t.TempDir()
	// Point to a directory so readConfig fails before writeConfig is attempted.
	cmd := exec.Command(os.Args[0], "-test.run=TestDeleteIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_DELETE_HELPER=1", "CFG="+dir)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestMainUpdateUnknownPlugin(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "update", "nop")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "unknown plugin nop") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestMainUpdateBuilderError(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "update", "slack", "-token", "env:T")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "choose -caller-token, -caller-jwt-key, -caller-jwks-url or -caller-introspection-url for API calls or -signing-secret for signed webhooks") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestMainListError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.Mkdir(cfg, 0755)
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "-file", cfg, "list")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

// Helper process for exercising updateIntegration in a separate process.
func TestUpdateIntegrationHelper(t *testing.T) {
	if os.Getenv("GO_WANT_UPDATE_HELPER") != "1" {
		return
	}
	cfg := os.Getenv("CFG")
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", cfg, "config file")
	updateIntegration(plugins.Integration{Name: "foo"})
	os.Exit(0)
}

func TestUpdateIntegrationReadError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.Mkdir(cfg, 0755)

	cmd := exec.Command(os.Args[0], "-test.run=TestUpdateIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_UPDATE_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestUpdateIntegrationWriteError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sub", "cfg.yaml")

	cmd := exec.Command(os.Args[0], "-test.run=TestUpdateIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_UPDATE_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestMainNoArgs(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "Usage: integrations") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestMainAddBuilderError(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestMainHelper", "--", "slack", "-token", "env:T")
	cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "choose -caller-token, -caller-jwt-key, -caller-jwks-url or -caller-introspection-url for API calls or -signing-secret for signed webhooks") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestListIntegrationHelper(t *testing.T) {
	if os.Getenv("GO_WANT_LIST_HELPER") != "1" {
		return
	}
	cfg := os.Getenv("CFG")
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", cfg, "config file")
	listIntegrations()
	os.Exit(0)
}

func TestListIntegrationsError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg.yaml")
	os.Mkdir(cfg, 0755)
	cmd := exec.Command(os.Args[0], "-test.run=TestListIntegrationHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_LIST_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestUpdatePreservesRuntimeSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	prev := *file
	*file = path
	t.Cleanup(func() { *file = prev })
	original := plugins.Integration{
		Name: "slack", Destination: "https://slack.com/", InRateLimit: 1, OutRateLimit: 7,
		RateLimitWindow: "30s", RateLimitStrategy: "token_bucket",
		IdleConnTimeout: "1s", TLSHandshakeTimeout: "2s", ResponseHeaderTimeout: "3s",
		TLSCA: "file:/certs/private.pem", DisableKeepAlives: true, MaxIdleConns: 32, MaxIdleConnsPerHost: 5,
	}
	if err := writeConfig([]plugins.Integration{original}); err != nil {
		t.Fatal(err)
	}
	addIntegration(plugins.Integration{Name: "other", Destination: "https://other.example"})
	if !deleteIntegration("other") {
		t.Fatal("delete failed")
	}
	updateIntegration(plugins.Slack("SLACK", "env:NEW", "env:WEBHOOK"))
	list, err := readConfig()
	if err != nil || len(list) != 1 {
		t.Fatalf("round trip returned %v, %v", list, err)
	}
	got := list[0]
	if len(got.IncomingAuth) != 1 || len(got.OutgoingAuth) != 1 || got.IncomingAuth[0].Type != "slack_signature" || got.OutgoingAuth[0].Type != "token" {
		t.Fatalf("missing updated auth %v", got)
	}
	got.IncomingAuth, got.OutgoingAuth = nil, nil
	if !reflect.DeepEqual(got, original) {
		t.Errorf("custom fields changed: %+v", got)
	}
	updateIntegration(plugins.Integration{Name: "slack", Destination: "https://new.example"})
	list, err = readConfig()
	if err != nil || len(list) != 1 || list[0].TLSCA != "" {
		t.Fatalf("TLS trust bundle carried to different destination %v, %v", list, err)
	}
}

func TestCLIRejectsAmbiguousEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	good := "integrations: [{name: foo}]\n"
	for _, tc := range []struct {
		args  []string
		input string
	}{
		{[]string{"update", "okta", "-name", "foo", "-domain", "http://tenant.example.org", "-token", "env:KEY"}, good},
		{[]string{"update", "ghe", "-name", "foo", "-domain", "https://PRIVATE@tenant.example.org/", "-token", "env:KEY", "-webhook-secret", "env:HOOK"}, good},
		{[]string{"update", "jira", "-name", "foo", "-cloud-id", "PRIVATE/bad", "-token", "env:KEY"}, good},
		{[]string{"delete", "foo", "-file", "other.yaml"}, good},
		{[]string{"rotate", "-name", "foo", "-from", "env:KEY", "-to", "PRIVATE"}, good},
		{[]string{"rotate", "-name", "foo", "-from", "env:PRIVATE", "-to", "env:NEXT"}, good},
		{[]string{"rotate", "-name", "missing", "-from", "env:PRIVATE", "-to", "env:NEXT"}, good},
		{[]string{"rotate", "-from", "env:PRIVATE", "-to", "env:NEXT"}, good},
		{[]string{"rotate", "-name", "foo", "-from", "env:PRIVATE", "-to", "env:NEXT"}, "integrations: [null]"},
		{[]string{"rotate", "-name", "foo", "-from", "env:PRIVATE", "-to", "env:PRIVATE"}, good},
		{[]string{"list", "-file", "other.yaml"}, good},
		{[]string{"delete", "missing"}, good},
		{[]string{"delete", "Key"}, "integrations: [{name: key}]"},
		{[]string{"update", "asana", "-name", "Key", "-token", "env:KEY"}, "integrations: [{name: key}]"},
		{[]string{"slack", "-token", "PRIVATE", "-caller-token", "env:CALLER"}, good},
		{[]string{"update", "token", "-name", "foo", "-destination", "https://user:PRIVATE@api.example.org", "-token", "env:UP"}, good},
		{[]string{"update", "jwt", "-name", "foo", "-destination", "wss://live.example.org", "-signing-key", "PRIVATE"}, good},
		{[]string{"update", "oauth2", "-name", "foo", "-destination", "https://api.example.org", "-token-url", "http://PRIVATE.test/token", "-client-secret", "env:SECRET"}, good},
		{[]string{"asana", "-token", "env:UP", "-caller-token", "PRIVATE"}, good},
		{[]string{"slack", "-token", "env:T", "-signing-secret", "env:WEBHOOK", "-caller-token", "env:CALLER"}, good},
		{[]string{"update", "slack", "-name", "foo", "-token", "env:T", "-caller-token", "env:CALLER"}, "integrations: [{name: foo, incoming_auth: [{type: slack_signature}]}]"},
		{[]string{"slack", "-name", "bad name", "-token", "env:T", "-signing-secret", "env:S"}, good},
		{[]string{"update", "slack", "-name", "foo", "-token", "env:T", "-signing-secret", "env:S"}, "integrations: [{name: foo, incoming_auth: [{type: mtls}]}]"},
		{[]string{"update", "slack", "-name", "foo", "-token", "env:T", "-signing-secret", "env:S"}, "integrations: [{name: foo, outgoing_auth: [{type: jwt}]}]"},
		{[]string{"delete", "foo"}, good + "---\nintegrations: []\n"},
		{[]string{"delete", "foo"}, "integrations: [{name: foo}, null]"},
		{[]string{"delete", "foo"}, "integrations: [{name: foo}, {name: FOO}]"},
		{[]string{"delete", "foo"}, "integrations: [{name: foo, in_rate_limit: PRIVATE}]"},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestMainHelper$", "--"}, tc.args...)...)
		cmd.Env = append(os.Environ(), "GO_WANT_INTEGRATIONS_HELPER=1")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err == nil || len(out) == 0 || strings.Contains(string(out), "PRIVATE") {
			t.Errorf("expected redacted failure for %v, got %q, %v", tc.args, out, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != tc.input {
			t.Fatalf("%v modified input: %v", tc.args, err)
		}
	}
}

func TestTokenRotationPreservesIncomingChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	prev := *file
	*file = path
	t.Cleanup(func() { *file = prev })
	original := plugins.Twilio("svc", "env:OLD")
	original.IncomingAuth = []plugins.AuthPluginConfig{{Type: "mtls", Params: map[string]any{"subjects": []any{"internal"}}}}
	if err := writeConfig([]plugins.Integration{original}); err != nil {
		t.Fatal(err)
	}
	updateIntegration(plugins.Twilio("svc", "env:NEW"))
	list, err := readConfig()
	if err != nil || len(list) != 1 || !reflect.DeepEqual(original.IncomingAuth, list[0].IncomingAuth) {
		t.Fatalf("lost inbound requirement: %+v, %v", list, err)
	}
	if len(list[0].OutgoingAuth) != 1 || !reflect.DeepEqual(list[0].OutgoingAuth[0].Params["secrets"], []any{"env:NEW"}) {
		t.Errorf("did not rotate credentials: %v", list)
	}
}

func TestCallerTokenRotation(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "config.yaml")
	t.Cleanup(func() { *file = old })
	build := func(options ...string) plugins.Integration {
		t.Helper()
		i, err := plugins.Get("slack")(append([]string{"-token", "env:UP"}, options...))
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	original := build("-caller-token", "env:OLD", "-caller-id", "reports", "-caller-header", "X-Key", "-caller-prefix", "Key ")
	p := original.IncomingAuth[0].Params
	p["Caller_ID"] = p["caller_id"]
	delete(p, "caller_id")
	addIntegration(original)
	for _, tc := range []struct {
		options []string
		want    map[string]any
	}{
		{nil, map[string]any{"Caller_ID": "reports", "header": "X-Key", "prefix": "Key "}},
		{[]string{"-caller-prefix="}, map[string]any{"Caller_ID": "reports", "header": "X-Key", "prefix": ""}},
		{[]string{"-caller-header", "X-Other", "-caller-id", "new-reports"}, map[string]any{"caller_id": "new-reports", "header": "X-Other"}},
	} {
		updateIntegration(build(append([]string{"-caller-token", "env:NEW"}, tc.options...)...))
		list, err := readConfig()
		if err != nil || len(list) != 1 || len(list[0].IncomingAuth) != 1 {
			t.Fatalf("invalid rotation: %v, %v", list, err)
		}
		tc.want["secrets"] = []any{"env:NEW"}
		if got := list[0].IncomingAuth[0]; got.Type != "token" || !reflect.DeepEqual(got.Params, tc.want) {
			t.Fatalf("wrong caller after rotation %#v", got)
		}
	}
}

func TestRotateAuthReferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	previous := *file
	*file = path
	t.Cleanup(func() { *file = previous })
	const original = `integrations:
  - name: other
    destination: https://other.example.org
    incoming_auth: &callers
      - type: token
        params: {caller_id: "env:OLD", Header: X-Client, Secrets: [env:OLD, env:OVERLAP]}
      - type: jwt
        params:
          jwks_url: https://id.example.org/keys
          algorithm: RS256
          issuer: env:OLD
          audience: app
          tls_ca: env:OLD
          tls_cert: env:OLD
          tls_key: env:OLD
    outgoing_auth: []
  - name: svc
    destination: wss://tenant.example.org/connect
    in_rate_limit: 77
    tls_ca: env:OLD
    incoming_auth: *callers
    outgoing_auth:
      - type: jwt
        params:
          secrets: [env:CURRENT, env:OLD]
          issuer: env:OLD
          claims: {secrets: [env:OLD], subtenant: 18446744073709551615}
      - type: oauth2
        params:
          header: X-Order
          token_url: https://id.example.org/token
          grant_type: token_exchange
          client_id: api
          Client_Secret: env:OLD
          tls_ca: env:OLD
          tls_cert: env:OLD
          tls_key: env:OLD
          actor_token: env:OLD
          subject_token: env:OLD
          scopes: [read, export]
          extra_params: {client_label: env:OLD}
      - type: oauth2
        params:
          header: X-Audit
          token_url: https://id.example.org/token
          client_id: audit
          client_auth: private_key_jwt
          client_assertion:
            algorithm: RS256
            SeCreTs: [env:OLD]
            claims: {secrets: [env:OLD]}
          grant_type: jwt_bearer
          assertion:
            issuer: test
            subject: reader
            secrets: [env:OLD]
      - type: oauth2
        params:
          token_url: https://id.example.org/token
          header: X-Account
          grant_type: refresh_token
          refresh_token: env:OLD
      - type: find_replace
        params: {body: true, find_secret: env:MARKER, replace_secret: env:OLD}
      - type: mtls
        params: {cert: env:CERT, key: env:OLD}
`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	expected, err := readConfig()
	if err != nil {
		t.Fatal(err)
	}
	const replacement = "file:/run/secrets/new"
	route := expected[1]
	route.IncomingAuth[0].Params["Secrets"].([]any)[0] = replacement
	for _, field := range []string{"tls_ca", "tls_cert", "tls_key"} {
		route.IncomingAuth[1].Params[field] = replacement
	}
	auth := route.OutgoingAuth
	auth[0].Params["secrets"].([]any)[1] = replacement
	for _, key := range []string{"Client_Secret", "tls_ca", "tls_cert", "tls_key", "actor_token", "subject_token"} {
		auth[1].Params[key] = replacement
	}
	auth[2].Params["client_assertion"].(map[string]any)["SeCreTs"].([]any)[0] = replacement
	auth[2].Params["assertion"].(map[string]any)["secrets"].([]any)[0] = replacement
	auth[3].Params["refresh_token"] = replacement
	auth[4].Params["replace_secret"] = replacement
	auth[5].Params["key"] = replacement
	args := []string{"-name", "SVC", "-from", "env:OLD", "-to", replacement}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if err := rotate(args); err == nil {
		t.Fatal("ignored write failure")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	out := captureOutput(func() { err = rotate(args) })
	if err != nil || !strings.Contains(out, "Updated 16 secret references on svc") {
		t.Fatalf("rotate: %v %q", err, out)
	}
	got, err := readConfig()
	if err != nil || !reflect.DeepEqual(got, expected) {
		t.Fatalf("unexpected change %v\n%#v", err, got)
	}
	if got[0].IncomingAuth[0].Params["Secrets"].([]any)[0] != "env:OLD" {
		t.Fatal("changed the source of a shared alias")
	}
	if err := rotate(args); err == nil {
		t.Fatal("matched unrelated fields")
	}
}

func TestDelegatedRouteUpdate(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "config.yaml")
	t.Cleanup(func() { *file = old })
	build := func(options ...string) plugins.Integration {
		t.Helper()
		args := []string{"-name", "orders", "-destination", "https://orders.example", "-exchange-caller", "-token-url", "https://id.example/token", "-client-id", "proxy", "-client-secret", "env:SECRET"}
		i, err := plugins.Get("oauth2")(append(args, options...))
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	missingCaller := []plugins.Integration{build("-caller-token", "env:CALLER", "-caller-id", "service")}
	if err := saveRoute(missingCaller, 0); err == nil || !strings.Contains(err.Error(), "-exchange-caller") {
		t.Fatalf("accepted static caller token: %v", err)
	}
	if _, err := os.Stat(*file); !os.IsNotExist(err) {
		t.Fatal("invalid integration written")
	}
	route := build("-caller-jwt-key", "file:/old.pem", "-caller-algorithm", "RS256", "-caller-issuer", "original", "-caller-audience", "proxy", "-caller-header", "X-Auth", "-caller-prefix", "JWT ", "-websocket-cookie", "__Host-auth", "-websocket-origin", "https://orders.example")
	params := route.IncomingAuth[0].Params
	params["require_exp"] = false
	params["require_certificate_binding"] = true
	params["leeway"] = "10s"
	params["required_claims"] = map[string]string{"tenant": "demo"}
	params["caller_claim"] = "client_id"
	params["scope_claim"] = "scp"
	params["required_scopes"] = []string{"read", "list"}
	addIntegration(route)
	for _, tc := range []struct {
		options                     []string
		key, issuer, header, prefix string
	}{
		{nil, "old", "original", "X-Auth", "JWT "},
		{[]string{"-caller-jwks-url", "https://id.example/keys", "-caller-tls-ca", "env:CA", "-caller-tls-cert", "env:CERT", "-caller-tls-key", "env:KEY", "-caller-algorithm", "RS256", "-caller-issuer", "original", "-caller-audience", "proxy"}, "remote", "original", "X-Auth", "JWT "},
		{nil, "remote", "original", "X-Auth", "JWT "},
		{[]string{"-caller-jwt-key", "file:/new.pem", "-caller-algorithm", "RS256"}, "new", "original", "X-Auth", "JWT "},
		{[]string{"-caller-jwt-key", "file:/new.pem", "-caller-algorithm", "RS256", "-caller-header", "X-Other", "-caller-issuer", "updated"}, "new", "updated", "X-Other", ""},
	} {
		updateIntegration(build(tc.options...))
		list, err := readConfig()
		if err != nil || len(list) != 1 || len(list[0].IncomingAuth) != 1 {
			t.Fatal("invalid route", err)
		}
		want := map[string]any{
			"secrets": []any{"file:/" + tc.key + ".pem"}, "algorithm": "RS256", "issuer": tc.issuer, "audience": "proxy",
			"require_exp": false, "require_certificate_binding": true, "leeway": "10s", "header": tc.header, "prefix": tc.prefix,
			"websocket_cookie": "__Host-auth", "websocket_origins": []any{"https://orders.example"},
			"required_claims": map[string]any{"tenant": "demo"}, "caller_claim": "client_id", "scope_claim": "scp", "required_scopes": []any{"read", "list"},
		}
		if tc.key == "remote" {
			delete(want, "secrets")
			want["jwks_url"] = "https://id.example/keys"
			want["tls_ca"], want["tls_cert"], want["tls_key"] = "env:CA", "env:CERT", "env:KEY"
		}
		if got := list[0].IncomingAuth[0]; got.Type != "jwt" || !reflect.DeepEqual(got.Params, want) {
			t.Fatalf("wrong verification settings: %#v", got)
		}
	}
}

func TestCallerUpdatePreservesUnknownRequirements(t *testing.T) {
	current := []plugins.AuthPluginConfig{{Type: "jwt", Params: map[string]any{
		"SeCreTs": []string{"env:OLD"}, "Algorithm": "RS256", "future_requirement": "keep", "prefix": "JWT ",
	}}}
	replacement := []plugins.AuthPluginConfig{{Type: "jwt", Params: map[string]any{
		"jwks_url": "https://id.example/keys", "issuer": "id", "audience": "api", "algorithm": "ES256", "header": "X-Auth",
	}}}
	preserveCallerOptions(current, replacement)
	params := replacement[0].Params
	if params["future_requirement"] != "keep" || len(params) != 6 {
		t.Fatal("dropped an existing requirement or retained an old credential option", params)
	}
	// If the editor does not understand a requirement, it must leave the file intact.
	old := *file
	*file = filepath.Join(t.TempDir(), "config.yaml")
	t.Cleanup(func() { *file = old })
	route := plugins.Twilio("reports", "env:OUT")
	route.IncomingAuth = replacement
	if err := saveRoute([]plugins.Integration{route}, 0); err == nil {
		t.Fatal("ignored unsupported caller option")
	}
	if _, err := os.Stat(*file); !os.IsNotExist(err) {
		t.Fatal("wrote invalid route")
	}
}

func TestUpdateIntrospectionProvider(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "config.yaml")
	t.Cleanup(func() { *file = old })
	build := func(extra ...string) plugins.Integration {
		t.Helper()
		args := []string{"-name", "reports", "-destination", "https://api.example", "-token", "env:API"}
		route, err := plugins.Get("token")(append(args, extra...))
		if err != nil {
			t.Fatal(err)
		}
		return route
	}
	route := build("-caller-introspection-url", "https://before.example/introspect", "-caller-client-id", "one",
		"-caller-tls-cert", "env:OLD_CERT", "-caller-tls-key", "env:OLD_KEY", "-caller-tls-ca", "env:OLD_CA", "-caller-client-auth", "tls_client_auth",
		"-caller-issuer", "identity", "-caller-audience", "api", "-caller-scope", "orders", "-caller-claim", "client_id",
		"-caller-require", "tenant=demo", "-caller-header", "X-Client", "-caller-prefix", "Token ")
	addIntegration(route)
	updateIntegration(build("-caller-introspection-url", "https://after.example/introspect", "-caller-client-id", "two", "-caller-client-secret", "env:CHECK"))
	updateIntegration(build())
	list, err := readConfig()
	if err != nil || len(list) != 1 || len(list[0].IncomingAuth) != 1 {
		t.Fatal("invalid route", err)
	}
	want := map[string]any{
		"introspection_url": "https://after.example/introspect", "client_id": "two", "client_secret": "env:CHECK",
		"issuer": "identity", "audience": "api", "required_scopes": []any{"orders"}, "caller_claim": "client_id",
		"required_claims": map[string]any{"tenant": "demo"}, "header": "X-Client", "prefix": "Token ",
	}
	if got := list[0].IncomingAuth[0]; got.Type != "oauth2" || !reflect.DeepEqual(got.Params, want) {
		t.Fatalf("inherited provider credentials or lost checks: %+v", got)
	}
	// Reverse the switch. No body secret or legacy signed client assertion
	// may accompany the new TLS credentials, even with mixed case fields.
	want["Client_Assertion"] = map[string]any{"secrets": []string{"env:OLD"}}
	next := build("-caller-introspection-url", "https://certs.example/introspect", "-caller-client-id", "three", "-caller-tls-cert", "env:CERT", "-caller-tls-key", "env:KEY")
	preserveCallerOptions([]plugins.AuthPluginConfig{{Type: "oauth2", Params: want}}, next.IncomingAuth)
	got := next.IncomingAuth[0].Params
	if got["client_secret"] != nil || got["Client_Assertion"] != nil || got["client_id"] != "three" || got["tls_cert"] != "env:CERT" || got["issuer"] != "identity" || plugins.ValidateCaller(next) != nil {
		t.Fatal("introspection client was not isolated")
	}
}

func TestUpdateCredentialSelection(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "config.yaml")
	t.Cleanup(func() { *file = old })
	build := func(args ...string) plugins.Integration {
		t.Helper()
		i, err := plugins.Get("openai")(append([]string{"-token", "env:A", "-token", "env:B"}, args...))
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	check := func(mode, second string) {
		t.Helper()
		items, err := readConfig()
		if err != nil || len(items) != 1 {
			t.Fatal(err)
		}
		r := items[0]
		if r.CredentialSelection != mode || !reflect.DeepEqual(r.OutgoingAuth[0].Params["secrets"], []any{"env:A", second}) {
			t.Fatal("selection settings lost")
		}
		if err := plugins.ValidateCaller(r); err != nil {
			t.Fatal(err)
		}
	}
	addIntegration(build("-caller-token", "env:IN", "-caller-id", "worker", "-credential-selection", "sticky"))
	check("sticky", "env:B")
	updateIntegration(build())
	check("sticky", "env:B")
	if err := rotate([]string{"-name", "openai", "-from", "env:B", "-to", "env:C"}); err != nil {
		t.Fatal(err)
	}
	check("sticky", "env:C")
	updateIntegration(build("-credential-selection", "round_robin"))
	check("round_robin", "env:B")
	updateIntegration(build("-credential-selection", "random"))
	check("random", "env:B")
}
