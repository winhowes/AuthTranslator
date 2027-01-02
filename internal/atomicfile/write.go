// Package atomicfile replaces private files using a temporary sibling.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
)

// Write syncs and closes the new file before replacing the old one.
func Write(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".authtranslator-*")
	if err != nil {
		return err
	}
	return commit(tmp, path, data)
}

func commit(tmp *os.File, path string, data []byte) error {
	_, err := tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
