package plugins

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilePluginLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("val\n"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	p := filePlugin{}
	got, err := p.Load(context.Background(), path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "val" {
		t.Fatalf("expected 'val', got %s", got)
	}
}

func TestFilePluginLoadMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	p := filePlugin{}
	if _, err := p.Load(context.Background(), path); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestFilePluginLoadKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	contents := "# comment\nGH_SECRET=secret\nSLACK_SECRET = some_other_secret\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	p := filePlugin{}
	got, err := p.Load(context.Background(), path+":SLACK_SECRET")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "some_other_secret" {
		t.Fatalf("expected 'some_other_secret', got %s", got)
	}
}

func TestFilePluginLoadKeyMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	if err := os.WriteFile(path, []byte("FOO=bar\n"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	p := filePlugin{}
	if _, err := p.Load(context.Background(), path+":BAZ"); err == nil || strings.Contains(err.Error(), "BAZ") || strings.Contains(err.Error(), path) {
		t.Fatal("expected a missing-key error without the reference")
	}
}

func TestFilePluginLoadKeySkipsNonMatching(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	contents := "# comment about the file\nIGNORED\nFOO=  value with space  \nBAR=bar\nFOO=second\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}

	p := filePlugin{}
	got, err := p.Load(context.Background(), path+":FOO")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "value with space" {
		t.Fatalf("expected trimmed value, got %q", got)
	}
}

func TestFilePluginLongEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	value := strings.Repeat("A", 128<<10) + "=="
	contents := "# " + value + "\r\n\nIGNORED\nLARGE=" + value + "\r\n\t KEY = first=part # literal \r\nKEY=second\nEMPTY=   \nLAST=end"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	p := filePlugin{}
	for name, want := range map[string]string{
		"LARGE": value, "KEY": "first=part # literal", "EMPTY": "", "LAST": "end",
	} {
		got, err := p.Load(t.Context(), path+":"+name)
		if err != nil || got != want {
			t.Errorf("entry %s: got %d bytes, want %d, error %v", name, len(got), len(want), err)
		}
	}
	if _, err := p.Load(t.Context(), path+":MISSING"); err == nil {
		t.Fatal("missing entry accepted")
	}
}

// Measure a cold load or refresh, including file I/O. Repeated requests
// for the same reference normally use the shared secret cache.
func BenchmarkFileSecret(b *testing.B) {
	for _, tc := range []struct {
		label    string
		contents string
		suffix   string
	}{
		{"plain", "  value\n", ""},
		{"small", "USER=A\nKEY=value\n", ":KEY"},
		{"many", strings.Repeat("OTHER=unrelated\n", 4096) + "KEY=value", ":KEY"},
		{"long", "CERT=" + strings.Repeat("X", 60<<10) + "\nKEY=value", ":KEY"},
	} {
		b.Run(tc.label, func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "secrets.env")
			if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
				b.Fatal(err)
			}
			p := filePlugin{}
			id := path + tc.suffix
			b.ReportAllocs()
			for b.Loop() {
				if v, err := p.Load(b.Context(), id); err != nil || v != "value" {
					b.Fatal("secret lookup failed", err)
				}
			}
		})
	}
}

func TestSplitPathAndKey(t *testing.T) {
	tests := map[string]struct {
		input string
		wantP string
		wantK string
	}{
		"no suffix":             {input: "/tmp/secret", wantP: "/tmp/secret", wantK: ""},
		"with key":              {input: "/tmp/secret:FOO", wantP: "/tmp/secret", wantK: "FOO"},
		"colon but empty":       {input: "/tmp/secret:", wantP: "/tmp/secret:", wantK: ""},
		"suffix has slash":      {input: "/tmp/secret:sub/path", wantP: "/tmp/secret:sub/path", wantK: ""},
		"windows path":          {input: `C:\\secrets\\file`, wantP: `C:\\secrets\\file`, wantK: ""},
		"windows path with key": {input: `C:\\secrets\\file:FOO`, wantP: `C:\\secrets\\file`, wantK: "FOO"},
		"multiple colons":       {input: "/tmp/a:b:c", wantP: "/tmp/a:b", wantK: "c"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			gotP, gotK := splitPathAndKey(tc.input)
			if gotP != tc.wantP || gotK != tc.wantK {
				t.Fatalf("splitPathAndKey(%q) = (%q,%q), want (%q,%q)", tc.input, gotP, gotK, tc.wantP, tc.wantK)
			}
		})
	}
}
