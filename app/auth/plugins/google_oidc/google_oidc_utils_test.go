package googleoidc

import (
	"encoding/base64"
	"fmt"
	"testing"
	"time"
)

func TestParseExpiryValid(t *testing.T) {
	exp := time.Now().Add(2 * time.Hour).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":` + fmt.Sprint(exp) + `}`))
	tok := "header." + payload + ".sig"
	got := parseExpiry(tok)
	if got.Unix() != exp {
		t.Fatalf("expected %d, got %d", exp, got.Unix())
	}
}

func TestParseExpiryInvalid(t *testing.T) {
	for _, raw := range []string{"bad", "h.b", "a.b.c.d", "h.!bad.sig", "h.e30.sig", "h.e30.", "h..sig"} {
		if !parseExpiry(raw).IsZero() {
			t.Errorf("treated %q as a valid ID token", raw)
		}
	}
}

func TestMalformedIDTokens(t *testing.T) {
	bad := base64.RawURLEncoding.EncodeToString([]byte("{"))
	for _, tok := range []string{"abc", "!.!.", bad + "." + bad + ".sig", "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJhIn0.sig"} {
		if googleAccepts(t, tok, "a") {
			t.Fatal("accepted a malformed or unsigned token")
		}
	}
}
