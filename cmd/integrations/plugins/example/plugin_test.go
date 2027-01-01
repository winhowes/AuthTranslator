//go:build example

package example

import (
	"testing"

	"github.com/winhowes/AuthTranslator/cmd/integrations/plugins"
)

func TestExampleBuilder(t *testing.T) {
	build := plugins.Get("example")
	if build == nil {
		t.Fatal("missing example builder")
	}
	for _, name := range []string{"example", "custom"} {
		var args []string
		if name != "example" {
			args = []string{"-name", name}
		}
		got, err := build(args)
		if err != nil || got.Name != name || got.Destination != "http://example.com" {
			t.Errorf("got %v, %v", got, err)
		}
	}
	if _, err := build([]string{"ignored", "-file", "elsewhere"}); err == nil {
		t.Fatal("ignored a trailing argument")
	}
}
