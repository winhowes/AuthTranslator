package plugins

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"

	"github.com/winhowes/AuthTranslator/app/secrets"
)

// filePlugin reads secrets from files on disk.
type filePlugin struct{}

func (filePlugin) Prefix() string { return "file" }

func (filePlugin) Load(ctx context.Context, id string) (string, error) {
	path, key := splitPathAndKey(id)

	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	if key == "" {
		return string(bytes.TrimSpace(b)), nil
	}

	// The file is already in memory. Walk its lines without a second
	// buffer or a scanner limit. Copy only the selected value into the cache.
	for line := range bytes.Lines(b) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		name, value, ok := bytes.Cut(line, []byte("="))
		if ok && string(bytes.TrimSpace(name)) == key {
			return string(bytes.TrimSpace(value)), nil
		}
	}
	return "", errors.New("secret key not found in file")
}

func splitPathAndKey(id string) (path, key string) {
	idx := strings.LastIndex(id, ":")
	if idx == -1 || idx+1 >= len(id) {
		return id, ""
	}

	suffix := id[idx+1:]
	if strings.ContainsAny(suffix, "/\\") {
		return id, ""
	}

	return id[:idx], suffix
}

func init() { secrets.Register(filePlugin{}) }
