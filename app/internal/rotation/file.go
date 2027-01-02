package rotation

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gofrs/flock"
	"github.com/winhowes/AuthTranslator/internal/atomicfile"
)

// Directory uses advisory locks for the short read-modify-write operation.
// The lock is on a stable sibling, since each commit replaces the state file.
// Configuration checks validate the path without creating the directory.
func Directory(path string, create bool) (*Store, error) {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, errors.New("cannot create OAuth refresh state directory")
		}
	} else {
		info, err := os.Stat(path)
		missing := errors.Is(err, os.ErrNotExist)
		if path == "" || !missing && (err != nil || !info.IsDir()) {
			return nil, errors.New("invalid OAuth refresh state directory")
		}
	}
	return New("file", directory(path)), nil
}

type directory string

func (d directory) path(id string) string {
	return filepath.Join(string(d), "oauth-"+id)
}

func (d directory) Read(ctx context.Context, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path := d.path(id)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxRecord {
		return "", ErrInvalid
	}
	return readRecord(path)
}

func readRecord(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", ErrStorage
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxRecord+1))
	if err != nil || len(data) == 0 || len(data) > MaxRecord {
		return "", ErrStorage
	}
	return string(data), nil
}

func (d directory) CompareAndSwap(ctx context.Context, id, before, after string) (bool, error) {
	path := d.path(id)
	lock := flock.New(path + ".lock")
	if _, err := lock.TryLockContext(ctx, 10*time.Millisecond); err != nil {
		return false, err
	}
	defer lock.Close()
	value, err := d.Read(ctx, id)
	if err != nil || value != before && value != after {
		return false, err
	}
	// Repeat the sync too if a previous rename succeeded but its
	// directory sync did not. The new contents alone are not an ACK.
	err = writeRecord(path, after)
	return err == nil, err
}

// Sync the directory entry after the rename where the OS supports it.
func writeRecord(path, value string) error {
	if err := atomicfile.Write(path, []byte(value)); err != nil || runtime.GOOS == "windows" {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
