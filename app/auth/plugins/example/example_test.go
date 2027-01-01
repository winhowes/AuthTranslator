//go:build example

package example

import (
	"net/http"
	"net/http/httptest"
	"testing"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
)

func TestRegisteredExample(t *testing.T) {
	p := authplugins.GetIncoming("example")
	if p == nil || p.Name() != "example" || len(p.RequiredParams())+len(p.OptionalParams()) != 0 {
		t.Fatal("incorrect example registration")
	}
	params, err := p.ParseParams(nil)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if err != nil || !p.Authenticate(r.Context(), r, params) {
		t.Errorf("unexpected example result %v", err)
	}
}
