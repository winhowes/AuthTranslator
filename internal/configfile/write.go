package configfile

import (
	"errors"
	"os"

	"github.com/winhowes/AuthTranslator/internal/atomicfile"
)

// Editors must not read through a symlink and later replace the link itself.
func regularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular configuration file")
	}
	return info, err
}

// Read opens a local file for editing. Only an absent file may be initialized.
func Read(path string, dest any, create bool) error {
	_, err := regularFile(path)
	if create && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return readFile(path, dest)
}

func readFile(path string, dest any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return Decode(f, dest)
}

// Write replaces a complete document in one rename. A new file is always
// private to the editing user, including while the data is being written.
func Write(path string, data []byte) error {
	if len(data) > MaxSize {
		return errors.New("configuration document exceeds 16 MiB")
	}
	info, err := regularFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && info.Mode().Perm()&0200 == 0 {
		return errors.New("configuration file is read-only")
	}
	return atomicfile.Write(path, data)
}
