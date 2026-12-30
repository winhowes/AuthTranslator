package configfile

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestDecode(t *testing.T) {
	type config struct {
		Params map[string]any
		List   []string
		More   []string
	}
	for _, tc := range []struct {
		doc string
		ok  bool
	}{
		{"list: [valid]", true},
		{"params: null", true},
		{"params: {alias: &shared [a]}\nlist: *shared\nmore: *shared", true},
		{"params: {alias: &shared [null]}\nlist: *shared", false},
		{"list: [null]", false},
		{"list:\n -", false},
		{"", false},
		{"{}", true},
		{"null", false},
		{"{}\n---\n{}", false},
		{"{}\n---\n[", false},
		{"unknown: sensitive", false},
		{"list: sensitive", false},
		{"list: [", false},
	} {
		var cfg config
		err := Decode(strings.NewReader(tc.doc), &cfg)
		if (err == nil) != tc.ok || err != nil && strings.Contains(err.Error(), "sensitive") {
			t.Errorf("Decode(%q) returned %v", tc.doc, err)
		}
	}
}

func TestDecodeLimitAndReadErrors(t *testing.T) {
	var cfg any
	if err := Decode(iotest.ErrReader(errors.New("private")), &cfg); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("expected a redacted read error, got %v", err)
	}
	if err := Decode(strings.NewReader(strings.Repeat("x", MaxSize+1)), &cfg); err == nil || !strings.Contains(err.Error(), "16 MiB") {
		t.Fatalf("expected an oversize error, got %v", err)
	}
}
