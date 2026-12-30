package authplugins

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins/env"
)

func TestBodyHMAC(t *testing.T) {
	t.Setenv("HOOK_TEST_KEY", "test-key")
	cfg := BodyHMAC{Header: "X-Signature", Prefix: "v1=", Secrets: []string{"missing_test_provider:bad", "env:HOOK_TEST_KEY"}, NewHash: sha256.New}
	mac := hmac.New(sha256.New, []byte("test-key"))
	io.WriteString(mac, "v1:123:payload")
	sig := "v1=" + hex.EncodeToString(mac.Sum(nil))
	for _, headers := range [][]string{nil, {sig, sig}, {"v2=" + sig[3:]}, {"v1=3"}, {"v1=" + strings.Repeat("z", 64)}} {
		req := httptest.NewRequest("POST", "/hook", strings.NewReader("payload"))
		req.Header[cfg.Header] = headers
		if cfg.Verify(t.Context(), req, "v1:123:") {
			t.Fatalf("accepted malformed signature %v", headers)
		}
		if _, ok := req.Context().Value(bodyKey{}).([]byte); ok {
			t.Fatal("read body before validating signature syntax")
		}
	}
	req := httptest.NewRequest("POST", "/hook", strings.NewReader("payload"))
	req.Header.Set(cfg.Header, sig)
	if !cfg.Verify(t.Context(), req, "v1:123:") || cfg.Verify(t.Context(), req, "v1:124:") {
		t.Fatal("signature did not bind the preamble")
	}
	body, err := io.ReadAll(req.Body)
	if err != nil || string(body) != "payload" {
		t.Fatal("body changed")
	}
	bad := &http.Request{Header: req.Header, Body: errReadCloser{}}
	if cfg.Verify(t.Context(), bad, "v1:123:") {
		t.Fatal("ignored body error")
	}
}
