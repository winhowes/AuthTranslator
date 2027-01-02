package rotation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/flock"
)

func TestDirectoryRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "state")
	start := func() *Store {
		s, err := Directory(path, true)
		if err != nil || s.Name() != "file" {
			t.Fatal(err)
		}
		return s
	}
	first := reserve(t, start(), bootstrap)
	next := strings.Repeat("secret-value", 1024)
	if err := first.Finish(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadDir(path)
	if err != nil || len(snapshot) != 2 {
		t.Fatal("expected one state file and lock", err)
	}
	for _, entry := range snapshot {
		info, err := entry.Info()
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatal("unexpected mode", err)
		}
		contents, err := os.ReadFile(filepath.Join(path, entry.Name()))
		if err != nil || strings.Contains(string(contents), next) || strings.Contains(string(contents), bootstrap) {
			t.Fatal("unsafe stored data", err)
		}
	}
	if err := reserve(t, start(), next).Finish(t.Context(), "more"); err != nil {
		t.Fatal(err)
	}
	reserve(t, start(), "more")
}

func TestConcurrentFileUpdates(t *testing.T) {
	d := directory(t.TempDir())
	const id = "shared"
	var won atomic.Int32
	var wg sync.WaitGroup
	for n := range 18 {
		wg.Go(func() {
			ok, err := d.CompareAndSwap(t.Context(), id, "", "new-"+strconv.Itoa(n))
			if err != nil {
				t.Error(err)
			}
			if ok {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("won %d times", won.Load())
	}
	winner, err := d.Read(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.CompareAndSwap(t.Context(), id, "", winner); !ok || err != nil {
		t.Fatal("retry rejected", err)
	}
	locker := flock.New(d.path(id) + ".lock")
	if err := locker.Lock(); err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	if ok, err := d.CompareAndSwap(ctx, id, winner, "other"); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ignored lock cancellation: %v %v", ok, err)
	}
	if _, err := d.Read(ctx, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if data, err := d.Read(t.Context(), id); err != nil || !strings.HasPrefix(data, "new-") {
		t.Fatalf("value=%q err=%v", data, err)
	}
}

func TestInvalidStateFiles(t *testing.T) {
	d := directory(t.TempDir())
	write := func(id string, value []byte) {
		if err := os.WriteFile(d.path(id), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("empty", nil)
	write("large", make([]byte, MaxRecord+1))
	if err := os.Mkdir(d.path("folder"), 0700); err != nil {
		t.Fatal(err)
	}
	invalid := []string{"folder", "large", "empty"}
	// Creating links on Windows can require additional privileges.
	if err := os.Symlink(d.path("empty"), d.path("link")); err == nil {
		invalid = append(invalid, "link")
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	for _, id := range invalid {
		if ok, err := d.CompareAndSwap(t.Context(), id, "", "payload"); ok || err == nil {
			t.Fatalf("replaced invalid %q", id)
		}
	}
	for _, path := range []string{"", d.path("empty")} {
		for _, create := range []bool{false, true} {
			if _, err := Directory(path, create); err == nil {
				t.Fatal("accepted invalid directory")
			}
		}
	}
	for _, id := range []string{"absent", "large"} {
		if _, err := readRecord(d.path(id)); err == nil {
			t.Fatal("read invalid file", id)
		}
	}
	if err := syncDirectory(d.path("absent")); err == nil {
		t.Fatal("synced missing directory")
	}
	if err := writeRecord(filepath.Join(d.path("empty"), "new"), "x"); err == nil {
		t.Fatal("wrote inside a file")
	}
}
