package authplugins

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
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
		body := strings.NewReader("payload")
		req := httptest.NewRequest("POST", "/hook", body)
		req.Header[cfg.Header] = headers
		if cfg.Verify(t.Context(), req, "v1:123:") {
			t.Fatalf("accepted malformed signature %v", headers)
		}
		if body.Len() != len("payload") {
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

func TestWebhookHMACConstructionFailure(t *testing.T) {
	t.Setenv("HOOK_HMAC_TEST", "test shared secret")
	refs := []string{"env:HOOK_HMAC_TEST"}
	body := []byte("message")
	shared := sha256.New()
	reused := func() hash.Hash { return shared }
	if sig, err := SignHMAC(t.Context(), refs, reused, body); err == nil || sig != nil {
		t.Fatal("signed with an unavailable hash")
	}
	if VerifyHMAC(t.Context(), refs, reused, nil, body) {
		t.Fatal("empty result verified after MAC construction failed")
	}
	sig, err := SignHMAC(t.Context(), refs, sha256.New, body)
	if err != nil || !VerifyHMAC(t.Context(), refs, sha256.New, sig, body[:2], body[2:]) {
		t.Fatal("unrelated requests failed after MAC rejection", err)
	}
	if sig, err := SignHMAC(t.Context(), nil, sha256.New, body); err == nil || sig != nil {
		t.Fatal("signed without a secret")
	}
}

func TestSignHMACSkipsRejectedKey(t *testing.T) {
	t.Setenv("HOOK_NEXT_A", "one valid signing key")
	t.Setenv("HOOK_NEXT_B", "one valid signing key")
	body := []byte("payload")
	first := true
	factory := func() hash.Hash {
		if first {
			first = false
			panic("runtime rejected the first key")
		}
		return sha256.New()
	}
	got, err := SignHMAC(t.Context(), []string{"env:HOOK_NEXT_A", "env:HOOK_NEXT_B"}, factory, body)
	want := hmac.New(sha256.New, []byte("one valid signing key"))
	want.Write(body)
	if err != nil || !hmac.Equal(got, want.Sum(nil)) {
		t.Fatal("did not sign with the available key", err)
	}
}
