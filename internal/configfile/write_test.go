package configfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateAtomicUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	var cfg struct{ Value string }
	if err := Read(path, &cfg, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file returned %v", err)
	}
	if err := Read(path, &cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("value: old\n")); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatalf("initial mode: %v %v", before, err)
	}
	if err := Write(path, []byte("value: new\n")); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || os.SameFile(before, after) || after.Mode().Perm() != 0600 {
		t.Fatalf("file was not privately replaced: %v %v", after, err)
	}
	if err := Read(path, &cfg, false); err != nil || cfg.Value != "new" {
		t.Fatalf("unexpected configuration %v, %v", cfg, err)
	}
}

func TestRefuseInvalidEditorPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "original")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(path, []byte("value: old\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{path, link, dir, filepath.Join(dir, "missing", "x")} {
		if err := Write(invalid, []byte("replacement")); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
	var cfg any
	if err := Read(link, &cfg, true); err == nil {
		t.Error("followed symlink")
	}
	if err := readFile(filepath.Join(dir, "removed"), &cfg); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("lost open failure: %v", err)
	}
	if err := Write(filepath.Join(dir, "large"), make([]byte, MaxSize+1)); err == nil {
		t.Fatal("accepted oversized output")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "value: old\n" {
		t.Fatalf("modified input on failed write: %q, %v", data, err)
	}
}
