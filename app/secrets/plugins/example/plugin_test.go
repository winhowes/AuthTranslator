//go:build example

package example

import (
	"testing"

	"github.com/winhowes/AuthTranslator/app/secrets"
)

func TestExampleReference(t *testing.T) {
	got, err := secrets.LoadSecret(t.Context(), "example:demo")
	if err != nil || got != "demo" {
		t.Fatalf("unexpected example result %q, %v", got, err)
	}
}
