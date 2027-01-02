package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	yaml "go.yaml.in/yaml/v4"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/winhowes/AuthTranslator/cmd/allowlist/plugins"
)

const fullAccessCapability = "dangerously_allow_full_access"

// helper to capture stdout from f
func captureOutput(f func()) string {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	old := os.Stdout
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out)
}

// helper to capture stderr from f
func captureStderr(f func()) string {
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	f()
	w.Close()
	os.Stderr = old
	data, _ := io.ReadAll(r)
	return string(data)
}

func TestAddEntryNewFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("failed to parse yaml: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: fullAccessCapability, Params: nil}}},
			},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%#v\nwant\n%#v", entries, want)
	}
}

func TestEditPreservesPolicyBodyLiterals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.yaml")
	const policy = `- integration: orders
  callers:
  - id: original
    rules:
    - path: /
      methods:
        GET: {protocol: websocket}
        POST:
          body: {id: 900719925474099300001, price: 1.00000000000000001, at: 2027-01-01, fields: [{123: "01"}, null]}
`
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })
	addEntry([]string{"-integration", "github", "-caller", "another", "-capability", "comment", "-params", "repo=org/repo"})
	entries, err := readEntries(false)
	if err != nil || len(entries) != 2 {
		t.Fatal("failed to reload edited rules", err)
	}
	methods := entries[0].Callers[0].Rules[0].Methods
	if methods["GET"].Protocol != "websocket" {
		t.Fatal("lost WebSocket restriction during edit")
	}
	body := methods["POST"].Body
	out, err := json.Marshal(body)
	if err != nil || string(out) != `{"at":"2027-01-01","fields":[{"123":"01"},null],"id":900719925474099300001,"price":1.00000000000000001}` {
		t.Fatalf("an unrelated edit changed the predicate: %s, %v", out, err)
	}
}

func TestAddEntryUpdateExisting(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{Integration: "github", Callers: []plugins.CallerConfig{{ID: "u1"}}},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "github", "-caller", "u1", "-capability", "comment", "-params", "repo=org/repo"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "github",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "comment", Params: map[string]interface{}{"repo": "org/repo"}}}}},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestAddEntryIntegrationCaseInsensitive(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{Integration: "Foo", Callers: []plugins.CallerConfig{{ID: "u1"}}},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "FOO", "-caller", "u1", "-capability", fullAccessCapability})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: fullAccessCapability, Params: nil}}}},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestListCapsOutput(t *testing.T) {
	out := captureOutput(func() { listCaps(nil) })
	if !strings.Contains(out, "slack:") {
		t.Fatalf("missing slack integration in output: %s", out)
	}
	if !strings.Contains(out, "post_as (params: username)") {
		t.Fatalf("missing capability info: %s", out)
	}
	if !strings.Contains(out, "post_channels_as (params: username,channels)") {
		t.Fatalf("missing capability info: %s", out)
	}
	if !strings.Contains(out, "post_channels (params: channels)") {
		t.Fatalf("missing capability info: %s", out)
	}
}

func TestRemoveEntry(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}, {Name: "cap2"}}},
			},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "cap1"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap2"}}},
			},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestRemoveEntryIntegrationCaseInsensitive(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "Foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}, {Name: "cap2"}}}},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "FOO", "-caller", "u1", "-capability", "cap1"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap2"}}}},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestRemoveEntryDeletesCaller(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}}}},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "cap1"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{{Integration: "foo", Callers: []plugins.CallerConfig{}}}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestAddEntryNewCaller(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1", Params: nil}}},
			},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "foo", "-caller", "u2", "-capability", fullAccessCapability})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1", Params: nil}}},
				{ID: "u2", Capabilities: []plugins.CapabilityConfig{{Name: fullAccessCapability, Params: nil}}},
			},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Logf("entries=%#v", entries)
		t.Logf("want=%#v", want)
		t.Fatalf("entries mismatch")
	}
}

func TestAddEntryDuplicateCapability(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "github",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "comment", Params: map[string]interface{}{"repo": "org/old"}}}},
			},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "github", "-caller", "u1", "-capability", "comment", "-params", "repo=org/new"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{
			Integration: "github",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "comment", Params: map[string]interface{}{"repo": "org/new"}}}},
			},
		},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch:\n%v\nwant\n%v", entries, want)
	}
}

func TestAddEntryParamTrim(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "sendgrid", "-caller", "u1", "-capability", "send_email", "-params", "from=me@example.com, replyTo = reply@example.com "})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	params := entries[0].Callers[0].Capabilities[0].Params
	if params["from"] != "me@example.com" || params["replyTo"] != "reply@example.com" {
		t.Fatalf("params not trimmed: %#v", params)
	}
}

func TestAddEntryIgnoresEmptyParams(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "sendgrid", "-caller", "u1", "-capability", "send_email", "-params", "from=me@example.com,, ,replyTo=reply@example.com"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	params := entries[0].Callers[0].Capabilities[0].Params
	if len(params) != 2 || params["from"] != "me@example.com" || params["replyTo"] != "reply@example.com" {
		t.Fatalf("unexpected params: %#v", params)
	}
}

func TestAddEntryParsesStructuredParams(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	addEntry([]string{"-integration", "slack", "-caller", "u1", "-capability", "post_channels", "-params", `channels=["C123","C456"]`})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	params := entries[0].Callers[0].Capabilities[0].Params
	channels, ok := params["channels"].([]interface{})
	if !ok || len(channels) != 2 || channels[0] != "C123" || channels[1] != "C456" {
		t.Fatalf("channels not parsed as JSON array: %#v", params["channels"])
	}
}

func TestAddEntryRejectsMalformedParams(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability, "-params", "repo"})
	})
	if !strings.Contains(out, "invalid param") {
		t.Fatalf("unexpected error output: %s", out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should not be created")
	}
}

func TestParseParamsStructuredValues(t *testing.T) {
	params, err := parseParams(`repo=org/repo,object={"labels":["bug"]},quoted="a\"b",empty=,none=null,enabled=true,disabled=false`)
	if err != nil {
		t.Fatalf("parseParams failed: %v", err)
	}

	want := map[string]interface{}{
		"repo":     "org/repo",
		"object":   map[string]interface{}{"labels": []interface{}{"bug"}},
		"quoted":   `a"b`,
		"empty":    "",
		"none":     nil,
		"enabled":  true,
		"disabled": false,
	}
	if !reflect.DeepEqual(params, want) {
		t.Fatalf("params mismatch:\n%#v\nwant\n%#v", params, want)
	}
}

func TestParseParamsErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "invalid param", input: "repo", want: "invalid param"},
		{name: "invalid json", input: "channels=[broken]", want: "invalid value for param channels"},
		{name: "unmatched close", input: "channels=]", want: "unmatched"},
		{name: "unterminated quote", input: `text="unterminated`, want: "unterminated quoted value"},
		{name: "unmatched bracket", input: "channels=[", want: "unmatched bracket or brace"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseParams(tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestAddEntryRejectsUnknownCapability(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "missing"})
	})
	if !strings.Contains(out, "unknown capability missing") {
		t.Fatalf("unexpected error output: %s", out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should not be created")
	}
}

func TestAddEntryRejectsInvalidCapabilityParam(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability, "-params", "extra=value"})
	})
	if !strings.Contains(out, "unknown param extra") {
		t.Fatalf("unexpected error output: %s", out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should not be created")
	}
}

func TestAddEntryMissingArgs(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureOutput(func() { addEntry([]string{}) })
	if !strings.Contains(out, "-integration, -capability and either -caller or -caller-regex required") {
		t.Fatalf("missing error message: %s", out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should not be created")
	}
}

func TestRemoveEntryIntegrationNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}}}},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "bar", "-caller", "u1", "-capability", "cap1"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if !reflect.DeepEqual(entries, initial) {
		t.Fatalf("entries changed unexpectedly")
	}
}

func TestRemoveEntryCapabilityNotFound(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}}}},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "capX"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if !reflect.DeepEqual(entries, initial) {
		t.Fatalf("entries changed unexpectedly")
	}
}

func TestRemoveEntrySkipsOtherCallers(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers: []plugins.CallerConfig{
				{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}}},
				{ID: "u2", Capabilities: []plugins.CapabilityConfig{{Name: "cap2"}}},
			},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "foo", "-caller", "u2", "-capability", "cap2"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(out, &entries); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	want := []plugins.AllowlistEntry{
		{Integration: "foo", Callers: []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1"}}}}},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries mismatch: %#v", entries)
	}
}

func TestRemoveEntryMissingLeavesFileUntouched(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "allow.yaml")

	initial := []plugins.AllowlistEntry{
		{
			Integration: "foo",
			Callers:     []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap1", Params: map[string]interface{}{}}}}},
		},
	}
	data, _ := yaml.Marshal(initial)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "missing"})

	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed reading file: %v", err)
	}
	if !bytes.Equal(data, out) {
		t.Fatal("a missing capability must leave the document untouched")
	}
}

func TestUsageOutput(t *testing.T) {
	oldFS := flag.CommandLine
	oldFile := file
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	buf := &bytes.Buffer{}
	flag.CommandLine.SetOutput(buf)
	file = flag.CommandLine.String("file", "allowlist.yaml", "allowlist file")
	t.Cleanup(func() {
		flag.CommandLine = oldFS
		file = oldFile
	})

	usage()
	out := buf.String()
	if !strings.Contains(out, "Usage: allowlist") {
		t.Fatalf("usage output unexpected: %s", out)
	}
}

func TestMainListCommand(t *testing.T) {
	oldFS := flag.CommandLine
	oldFile := file
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	flag.CommandLine.SetOutput(os.Stdout)
	file = flag.CommandLine.String("file", "allowlist.yaml", "allowlist file")
	t.Cleanup(func() {
		flag.CommandLine = oldFS
		file = oldFile
	})

	origArgs := os.Args
	os.Args = []string{"allowlist", "list"}
	defer func() { os.Args = origArgs }()

	out := captureOutput(main)
	if !strings.Contains(out, "slack:") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// Helper process for exercising main() in a separate process
func TestAllowlistMainHelper(t *testing.T) {
	if os.Getenv("GO_WANT_ALLOWLIST_HELPER") != "1" {
		return
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			break
		}
	}
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", "allowlist.yaml", "allowlist file")
	main()
	os.Exit(0)
}

func TestMainUnknownCommand(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestAllowlistMainHelper", "--", "badcmd")
	cmd.Env = append(os.Environ(), "GO_WANT_ALLOWLIST_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "Usage: allowlist") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestAddEntryInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow.yaml")
	os.WriteFile(path, []byte(":"), 0644)
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability})
	})
	if out == "" {
		t.Fatalf("expected error output")
	}
	data, _ := os.ReadFile(path)
	if string(data) != ":" {
		t.Fatalf("file changed")
	}
}

func TestAddEntryReadFileError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dir")
	os.Mkdir(path, 0755)
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability})
	})
	if out == "" {
		t.Fatalf("expected error output")
	}
}

func TestRemoveEntryMissingArgs(t *testing.T) {
	out := captureOutput(func() { removeEntry([]string{}) })
	if !strings.Contains(out, "-integration, -capability and either -caller or -caller-regex required") {
		t.Fatalf("missing error message")
	}
}

func TestMainAddRemoveCommands(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow.yaml")

	oldFS := flag.CommandLine
	oldFile := file
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	flag.CommandLine.SetOutput(os.Stdout)
	file = flag.CommandLine.String("file", path, "allowlist file")
	t.Cleanup(func() { flag.CommandLine = oldFS; file = oldFile })

	origArgs := os.Args
	os.Args = []string{"allowlist", "add", "-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability}
	main()
	os.Args = []string{"allowlist", "remove", "-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability}
	main()
	os.Args = origArgs

	data, _ := os.ReadFile(path)
	var entries []plugins.AllowlistEntry
	yaml.Unmarshal(data, &entries)
	if len(entries) != 1 || entries[0].Integration != "foo" || entries[0].Callers == nil || len(entries[0].Callers) != 0 {
		t.Fatalf("expected explicit empty callers, got %v", entries)
	}
}

// Helper process for exercising addEntry in a separate process
func TestAddEntryHelper(t *testing.T) {
	if os.Getenv("GO_WANT_ADD_HELPER") != "1" {
		return
	}
	cfg := os.Getenv("CFG")
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	file = flag.CommandLine.String("file", cfg, "allowlist file")
	addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability})
	os.Exit(0)
}

func TestAddEntryWriteError(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "no", "allow.yaml")
	cmd := exec.Command(os.Args[0], "-test.run=TestAddEntryHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_ADD_HELPER=1", "CFG="+cfg)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if len(out) == 0 {
		t.Fatalf("expected error output")
	}
}

func TestAddEntryMarshalError(t *testing.T) {
	oldMarshal := yamlMarshal
	oldExit := exitFunc
	yamlMarshal = func(interface{}) ([]byte, error) {
		return nil, fmt.Errorf("marshal error")
	}
	exitFunc = func(code int) {
		panic(fmt.Sprintf("exit %d", code))
	}
	t.Cleanup(func() {
		yamlMarshal = oldMarshal
		exitFunc = oldExit
	})
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected exit")
		}
	}()

	addEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", fullAccessCapability})
}

func TestRemoveEntryMarshalError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow.yaml")
	initial := []plugins.AllowlistEntry{{Integration: "foo", Callers: []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap"}}}}}}
	data, _ := yaml.Marshal(initial)
	os.WriteFile(path, data, 0644)

	oldMarshal := yamlMarshal
	oldExit := exitFunc
	oldFile := *file
	yamlMarshal = func(interface{}) ([]byte, error) {
		return nil, fmt.Errorf("marshal error")
	}
	exitFunc = func(code int) {
		panic(fmt.Sprintf("exit %d", code))
	}
	*file = path
	t.Cleanup(func() {
		yamlMarshal = oldMarshal
		exitFunc = oldExit
		*file = oldFile
	})
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected exit")
		}
	}()

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "cap"})
}

func TestRemoveEntryWriteError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow.yaml")
	initial := []plugins.AllowlistEntry{{Integration: "foo", Callers: []plugins.CallerConfig{{ID: "u1", Capabilities: []plugins.CapabilityConfig{{Name: "cap"}}}}}}
	data, _ := yaml.Marshal(initial)
	os.WriteFile(path, data, 0644)

	oldWrite := writeFile
	oldExit := exitFunc
	oldFile := *file
	writeFile = func(string, []byte) error {
		return fmt.Errorf("write fail")
	}
	exitFunc = func(code int) {
		panic(fmt.Sprintf("exit %d", code))
	}
	*file = path
	t.Cleanup(func() {
		writeFile = oldWrite
		exitFunc = oldExit
		*file = oldFile
	})
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected exit")
		}
	}()

	removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "cap"})
}

func TestRemoveEntryInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allow.yaml")
	os.WriteFile(path, []byte(":"), 0644)
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "c"})
	})
	if out == "" {
		t.Fatalf("expected error output")
	}
	data, _ := os.ReadFile(path)
	if string(data) != ":" {
		t.Fatalf("file changed")
	}
}

func TestRemoveEntryReadFileError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dir")
	os.Mkdir(path, 0755)
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })

	out := captureStderr(func() {
		removeEntry([]string{"-integration", "foo", "-caller", "u1", "-capability", "c"})
	})
	if out == "" {
		t.Fatalf("expected error output")
	}
}

func TestMainNoArgs(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestAllowlistMainHelper", "--")
	cmd.Env = append(os.Environ(), "GO_WANT_ALLOWLIST_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(string(out), "Usage: allowlist") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestRemoveEntryPreservesRulesAndWildcardBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.yaml")
	old := *file
	*file = path
	t.Cleanup(func() { *file = old })
	input := `- integration: test
  callers:
  - id: user
    capabilities: [{name: old}]
  - id: editor
    capabilities: [{name: old}]
    rules:
    - path: /keep
      methods:
        GET:
          query:
            q: ["params: {}"]
  - id: reader
    rules: [{path: /direct, methods: {GET: {}}}]
  - capabilities: [{name: wildcard}]
`
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	for _, caller := range []string{"user", "editor", "reader"} {
		removeEntry([]string{"-integration", "test", "-caller", caller, "-capability", "old"})
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []plugins.AllowlistEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || len(entries[0].Callers) != 4 {
		t.Fatalf("lost a caller: %s", data)
	}
	callers := entries[0].Callers
	if callers[0].Rules == nil || len(callers[0].Rules) != 0 || len(callers[0].Capabilities) != 0 {
		t.Fatal("a named caller would have inherited wildcard access")
	}
	if len(callers[1].Capabilities) != 0 || callers[1].Rules[0].Methods["GET"].Query["q"][0] != "params: {}" || callers[2].Rules[0].Path != "/direct" {
		t.Fatal("a direct rule was lost or rewritten")
	}
	if len(callers[3].Capabilities) != 1 {
		t.Fatal("lost wildcard")
	}
	addEntry([]string{"-integration", "test", "-caller", "*", "-capability", fullAccessCapability})
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries[0].Callers) != 4 || len(entries[0].Callers[3].Capabilities) != 2 {
		t.Fatalf("implicit wildcard was duplicated: %s", data)
	}
}

func TestCommandsPreserveInvalidOrAmbiguousDocuments(t *testing.T) {
	old := *file
	t.Cleanup(func() { *file = old })
	*file = filepath.Join(t.TempDir(), "allow.yaml")
	for _, doc := range []string{"", "null", "-", "[]\n---\n[]", "[{integration: test, unknown: value}]",
		"[{integration: test}]",
		"[{integration: Key, callers: []}]",
		"[{integration: test, callers: []}, {integration: TEST, callers: []}]",
		"[{integration: test, callers: [{id: ' a', rules: []}]}]",
		"[{integration: test, callers: [{id: '*', rules: []}, {rules: []}]}]"} {
		if err := os.WriteFile(*file, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		for _, command := range []func([]string) bool{addEntry, removeEntry} {
			out := captureStderr(func() {
				command([]string{"-integration", "test", "-caller", "user", "-capability", fullAccessCapability})
			})
			if data, err := os.ReadFile(*file); err != nil || string(data) != doc || out == "" {
				t.Fatalf("expected %q to be preserved with an error, got %q (%v, %q)", doc, data, err, out)
			}
		}
	}
}

func TestMainEditFailuresReturnNonzero(t *testing.T) {
	for _, op := range []string{"add", "remove"} {
		file := filepath.Join(t.TempDir(), "allowlist.yaml")
		if op == "add" {
			if err := os.WriteFile(file, []byte("[]\n---\n[]"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(os.Args[0], "-test.run=TestAllowlistMainHelper", "--", "-file", file, op, "-integration", "test", "-caller", "one", "-capability", fullAccessCapability)
		cmd.Env = append(os.Environ(), "GO_WANT_ALLOWLIST_HELPER=1")
		if out, err := cmd.CombinedOutput(); err == nil || len(out) == 0 || cmd.ProcessState.ExitCode() != 1 {
			t.Fatalf("%s returned %v with output %s", op, err, out)
		}
	}
}

func TestRejectTrailingArguments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.yaml")
	orig := "[]\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"add", "remove", "list"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAllowlistMainHelper$", "--", operation, "-integration", "slack", "-caller", "user", "-capability", fullAccessCapability, "extra", "-file", "other.yaml")
		cmd.Env = append(os.Environ(), "GO_WANT_ALLOWLIST_HELPER=1")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err == nil || len(out) == 0 {
			t.Errorf("%s accepted extra arguments: %q", operation, out)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != orig {
			t.Fatalf("%s edited the default policy: %v", operation, err)
		}
	}
}

func TestRejectAmbiguousCapabilityResource(t *testing.T) {
	old := *file
	t.Cleanup(func() { *file = old })
	*file = filepath.Join(t.TempDir(), "allow.yaml")
	before := "[]\n"
	if err := os.WriteFile(*file, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ service, cap, param string }{
		{"github", "create_issue", "repo=org/*"},
		{"github", "comment", "repo=org/a, repo = org/b"},
		{"ghe", "update_issue", "repo=org/.."},
		{"gitlab", "create_issue", "project=**"},
		{"slack", "post_channels", `channels=["C1",[]]`},
	} {
		out := captureStderr(func() {
			addEntry([]string{"-integration", tc.service, "-caller", "u1", "-capability", tc.cap, "-params", tc.param})
		})
		if out == "" {
			t.Errorf("expected an error for %s", tc.param)
		}
		if got, err := os.ReadFile(*file); err != nil || string(got) != before {
			t.Fatalf("modified policy for %s", tc.param)
		}
	}
}

func TestNamedCapabilityEdits(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "policy.yaml")
	t.Cleanup(func() { *file = old })
	args := func(route, grant string) []string {
		return []string{"-integration", route, "-caller", "bot", "-capability", grant}
	}
	add := func(route, grant, user string) {
		t.Helper()
		if !addEntry(append(args(route, grant), "-params", "username="+user)) {
			t.Fatal("grant failed")
		}
	}
	add("slack-prod", "slack.post_as", "first")
	add("slack", "post_as", "old")
	add("SLACK", "slack.post_as", "updated")
	add("slack-prod", "slack.post_as", "prod")
	entries, err := readEntries(false)
	if err != nil || len(entries) != 2 {
		t.Fatal(entries, err)
	}
	for j, want := range []struct{ name, user string }{{"slack.post_as", "prod"}, {"post_as", "updated"}} {
		if len(entries[j].Callers) != 1 {
			t.Fatal("lost caller")
		}
		grants := entries[j].Callers[0].Capabilities
		if len(grants) != 1 || grants[0].Name != want.name || grants[0].Params["username"] != want.user {
			t.Fatalf("incorrect grants %+v", grants)
		}
	}
	if !removeEntry(args("SLACK", "slack.post_as")) {
		t.Fatal("failed to remove short name by qualified name")
	}
	entries, err = readEntries(false)
	if err != nil || len(entries) != 2 || len(entries[0].Callers) != 1 || len(entries[1].Callers) != 0 {
		t.Fatalf("removed wrong grant %v, %v", entries, err)
	}
	if !removeEntry(args("slack-prod", "slack.post_as")) {
		t.Fatal("failed to remove named capability")
	}
	entries, err = readEntries(false)
	if err != nil || len(entries[0].Callers) != 0 {
		t.Fatal("kept a revoked grant", entries, err)
	}
}

func TestEditTargetValidation(t *testing.T) {
	old := *file
	t.Cleanup(func() { *file = old })
	*file = filepath.Join(t.TempDir(), "allowlist.yaml")
	args := func(name, id string) []string {
		return []string{"-integration", name, "-caller", id, "-capability", fullAccessCapability}
	}
	for _, id := range []string{"*", "Key", "service principal", "部署"} {
		if !addEntry(args("KEY", id)) {
			t.Fatal("valid caller rejected", id)
		}
	}
	initial, err := os.ReadFile(*file)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range [][]string{args("Key", "*"), args("key", " trailing "), args("key", "a\nb"), args("bad/name", "*")} {
		for _, edit := range []func([]string) bool{addEntry, removeEntry} {
			if edit(target) {
				t.Fatal("accepted invalid target", target)
			}
			if data, err := os.ReadFile(*file); err != nil || !bytes.Equal(data, initial) {
				t.Fatalf("changed policy for %q: %v", target, err)
			}
		}
	}
}

func TestListOnePreset(t *testing.T) {
	got := captureOutput(func() {
		if !listCaps([]string{"OpenAI"}) {
			t.Error("unrecognized preset")
		}
	})
	if !strings.HasPrefix(got, "openai:\n") || !strings.Contains(got, "  responses_websocket\n") || !strings.Contains(got, "  create_response (params: model)\n") || strings.Contains(got, "slack:") || strings.Contains(got, "(params: )") {
		t.Fatal(got)
	}
	if !listCaps([]string{"-help"}) {
		t.Error("failed to show list help")
	}
	message := captureStderr(func() {
		if listCaps([]string{"wrong_preset"}) {
			t.Error("unknown preset succeeded")
		}
	})
	if !strings.Contains(message, "unknown preset") {
		t.Error(message)
	}
}

func TestReplaceCapabilitySet(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "policy.yaml")
	t.Cleanup(func() { *file = old })
	const before = `- integration: github
  callers:
    - id: bot
      capabilities:
        - name: comment
          params: {repo: team/common}
        - name: github.create_issue
          params: {repo: team/old}
        - name: update_issue
          params: {repo: team/common}
        - name: create_issue
          params: {repo: team/stale}
    - id: other
      capabilities:
        - name: create_issue
          params: {repo: team/other}
`
	if err := os.WriteFile(*file, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-integration", "GitHub", "-caller", "bot", "-capability", "create_issue"}
	add := func(groups ...string) bool {
		command := append([]string{}, args...)
		for _, g := range groups {
			command = append(command, "-params", g)
		}
		return addEntry(command)
	}
	for _, bad := range []string{"broken", "repo=team/*"} {
		msg := captureStderr(func() {
			if add("repo=team/api", bad) {
				t.Error("accepted a partially invalid edit")
			}
		})
		if data, err := os.ReadFile(*file); err != nil || string(data) != before || !strings.Contains(msg, "grant 2") {
			t.Fatalf("did not reject grant 2 atomically: %v %s", err, msg)
		}
	}
	check := func(repos ...string) {
		t.Helper()
		entries, err := readEntries(false)
		if err != nil || len(entries) != 1 || len(entries[0].Callers) != 2 {
			t.Fatal(entries, err)
		}
		callers := entries[0].Callers
		if len(callers[1].Capabilities) != 1 || callers[1].Capabilities[0].Params["repo"] != "team/other" {
			t.Fatal("edited other caller")
		}
		grants := callers[0].Capabilities
		if len(grants) != len(repos)+2 || grants[0].Name != "comment" || grants[len(grants)-1].Name != "update_issue" {
			t.Fatalf("unrelated or stale grants: %+v", grants)
		}
		for i, repo := range repos {
			if g := grants[i+1]; g.Name != "create_issue" || g.Params["repo"] != repo {
				t.Fatal(grants)
			}
		}
	}
	for range 2 {
		if !add("repo=team/api", "repo=team/web") {
			t.Fatal("could not grant both repositories")
		}
		check("team/api", "team/web")
	}
	args[5] = "github.create_issue"
	if !add("repo=team/web") {
		t.Fatal("could not narrow permissions")
	}
	check("team/web")
	if !add("repo=team/api", "repo=team/web") || !removeEntry(args) {
		t.Fatal("could not revoke both grants")
	}
	check()
}

func TestCallerRegexEdits(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "policy.yaml")
	t.Cleanup(func() { *file = old })
	args := func(flag, id string) []string {
		return []string{"-integration", "test", flag, id, "-capability", fullAccessCapability}
	}
	read := func() []plugins.CallerConfig {
		t.Helper()
		entries, err := readEntries(false)
		if err != nil || len(entries) != 1 {
			t.Fatal(entries, err)
		}
		return entries[0].Callers
	}
	group := args("-caller-regex", `team-\d+`)
	worker := args("-caller", "team-12")
	other := args("-caller", "other")
	if !addEntry(group) || !addEntry(group) || !addEntry(worker) || !addEntry(other) {
		t.Fatal("add failed")
	}
	if !removeEntry(other) || !removeEntry(worker) {
		t.Fatal("remove failed")
	}
	if got := read(); len(got) != 2 || got[0].IDRegex != `team-\d+` || got[0].ID != "" || got[1].ID != "team-12" || got[1].Rules == nil {
		t.Fatalf("lost group or exposed its permissions to a revoked caller: %+v", got)
	}
	wild := args("-caller", "*")
	if !addEntry(wild) || !removeEntry(group) {
		t.Fatal("wildcard or group edit failed")
	}
	if got := read(); len(got) != 3 || got[0].Rules == nil || len(got[0].Capabilities) != 0 || got[2].ID != "*" || len(got[2].Capabilities) != 1 {
		t.Fatalf("lost wildcard or exposed its permissions: %+v", got)
	}
	if !removeEntry(wild) || !addEntry(args("-caller-regex", "other.*")) || !removeEntry(args("-caller-regex", "other.*")) || len(read()) != 2 {
		t.Fatal("failed to remove a grant without a fallback")
	}
	if addEntry(args("-caller-regex", "[")) || addEntry(append(group, "-caller", "literal")) || removeEntry(args("-caller-regex", "")) {
		t.Fatal("accepted invalid caller selector")
	}
}

func TestRegexRulesSurviveCapabilityEdits(t *testing.T) {
	old := *file
	*file = filepath.Join(t.TempDir(), "policy.yaml")
	t.Cleanup(func() { *file = old })
	doc := `- integration: test
  callers:
  - id_regex: 'account-[0-9]+'
    rules:
    - path_regex: '/items/\d+'
      methods:
        POST:
          headers_regex: {X-Team: 'blue|red'}
          query_regex: {region: 'us-.*'}
          body_regex: {tags: ['team\.\d+'], id: 9007199254740993, active: true, retired: null}
`
	if err := os.WriteFile(*file, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := readEntries(false)
	if err != nil {
		t.Fatal(err)
	}
	if !addEntry([]string{"-integration", "test", "-caller", "*", "-capability", fullAccessCapability}) {
		t.Fatal("add failed")
	}
	after, err := readEntries(false)
	if err != nil || len(after[0].Callers) != 2 || !reflect.DeepEqual(before[0].Callers[0], after[0].Callers[0]) {
		t.Fatal("editing a wildcard changed a regex rule", after, err)
	}
}
