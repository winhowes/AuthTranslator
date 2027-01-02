package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateReplacement(t *testing.T) {
	dir := t.TempDir()
	if err := Write(filepath.Join(dir, "missing", "state"), nil); err == nil {
		t.Fatal("created file in missing directory")
	}
	path := filepath.Join(dir, "state")
	for _, v := range []string{"initial", "replacement"} {
		if err := Write(path, []byte(v)); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != v {
			t.Fatalf("read state: %v", err)
		}
		info, err := os.Stat(path)
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatal("state file is not private")
		}
	}
}

func TestCommitFailureCleanup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, failWrite := range []bool{true, false} {
		tmp, err := os.CreateTemp(dir, ".test-*")
		if err != nil {
			t.Fatal(err)
		}
		target := dir // A directory cannot be replaced by a regular file.
		if failWrite {
			target = path
			if err := tmp.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := commit(tmp, target, []byte("new")); err == nil {
			t.Fatalf("expected failure, failWrite=%v", failWrite)
		}
		if _, err := os.Stat(tmp.Name()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temporary file leaked: %v", err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "unchanged" {
			t.Fatalf("original changed on failure: %q, %v", data, err)
		}
	}
}
