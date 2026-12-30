package slacksignature

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/winhowes/AuthTranslator/app/secrets"

	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

func TestSlackSignatureAuth(t *testing.T) {
	body := "hello"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	base := fmt.Sprintf("v0:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte(base))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{sig},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed")
	}
	p.StripAuth(r, cfg)
	if h := r.Header.Get("X-Slack-Signature"); h != "" {
		t.Fatalf("expected signature header stripped, got %s", h)
	}
	if ts := r.Header.Get("X-Slack-Request-Timestamp"); ts != "" {
		t.Fatalf("expected timestamp header stripped, got %s", ts)
	}
}

func TestSlackSignatureAuthOldTimestamp(t *testing.T) {
	body := "hello"
	ts := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	base := fmt.Sprintf("v0:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte(base))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{sig},
	}, Body: io.NopCloser(strings.NewReader(body))}

	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestSlackSignatureAuthBadTimestamp(t *testing.T) {
	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{"notanint"},
		"X-Slack-Signature":         []string{"v0=abc"},
	}, Body: io.NopCloser(strings.NewReader(""))}

	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to fail")
	}
}

func TestSlackSignatureDefaults(t *testing.T) {
	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfgI, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, ok := cfgI.(*slackSigParams)
	if !ok {
		t.Fatalf("unexpected config type %T", cfgI)
	}
	if cfg.Version != "v0" || cfg.SigHeader != "X-Slack-Signature" || cfg.TimestampHeader != "X-Slack-Request-Timestamp" || cfg.Tolerance != 300 {
		t.Fatalf("unexpected defaults %+v", cfg)
	}
}

func TestSlackSignatureOptionalParams(t *testing.T) {
	p := SlackSignatureAuth{}
	if got := p.OptionalParams(); len(got) != 4 || got[0] != "version" {
		t.Fatalf("unexpected optional params: %v", got)
	}
}

func TestSlackSignatureCustomParams(t *testing.T) {
	body := "abc"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	base := fmt.Sprintf("v1:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("good"))
	mac.Write([]byte(base))
	sig := "v1=" + hex.EncodeToString(mac.Sum(nil))

	hdr := http.Header{}
	hdr.Set("TS", ts)
	hdr.Set("SIGN", sig)
	r := &http.Request{Header: hdr, Body: io.NopCloser(strings.NewReader(body))}

	p := SlackSignatureAuth{}
	t.Setenv("BAD", "bad")
	t.Setenv("GOOD", "good")
	cfg, err := p.ParseParams(map[string]interface{}{
		"secrets":    []string{"env:BAD", "env:GOOD"},
		"version":    "v1",
		"sig_header": "SIGN",
		"ts_header":  "TS",
		"tolerance":  int64(60),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed with custom params")
	}
}

func TestAbs(t *testing.T) {
	if abs(5) != 5 || abs(-5) != 5 || abs(0) != 0 {
		t.Fatalf("abs basic cases failed")
	}
	if abs(math.MinInt64) != math.MaxInt64 {
		t.Fatalf("abs MinInt64 mismatch")
	}
}

func TestSlackSignatureMissingSig(t *testing.T) {
	body := "hi"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := SlackSignatureAuth{}
	t.Setenv("SEC", "k")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail without signature header")
	}
}

func TestSlackSignatureWrongSecret(t *testing.T) {
	body := "msg"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	base := fmt.Sprintf("v0:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("good"))
	mac.Write([]byte(base))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))
	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{sig},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := SlackSignatureAuth{}
	t.Setenv("BAD", "bad")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:BAD"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail with wrong secret")
	}
}

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, errors.New("err") }
func (errReadCloser) Close() error             { return nil }

func TestSlackSignatureRequiredParams(t *testing.T) {
	p := SlackSignatureAuth{}
	if got := p.RequiredParams(); len(got) != 1 || got[0] != "secrets" {
		t.Fatalf("unexpected required params %v", got)
	}
}

func TestSlackSignatureParseParamsMissingSecrets(t *testing.T) {
	p := SlackSignatureAuth{}
	if _, err := p.ParseParams(map[string]interface{}{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
}

func TestSlackSignatureMissingTimestamp(t *testing.T) {
	body := "b"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	base := fmt.Sprintf("v0:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("key"))
	mac.Write([]byte(base))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))
	r := &http.Request{Header: http.Header{
		"X-Slack-Signature": []string{sig},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail without timestamp")
	}
}

func TestSlackSignatureBodyReadError(t *testing.T) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{"v0=" + strings.Repeat("a", 64)},
	}, Body: errReadCloser{}}
	p := SlackSignatureAuth{}
	t.Setenv("SEC", "key")
	cfg, _ := p.ParseParams(map[string]interface{}{"secrets": []string{"env:SEC"}})
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected auth to fail on body read error")
	}
}

func TestSlackSignatureAuthMultipleSecrets(t *testing.T) {
	body := "multi"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	base := fmt.Sprintf("v0:%s:%s", ts, body)
	mac := hmac.New(sha256.New, []byte("good"))
	mac.Write([]byte(base))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{sig},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := SlackSignatureAuth{}
	t.Setenv("BAD", "bad")
	t.Setenv("GOOD", "good")
	cfg, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:BAD", "env:GOOD"}})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected authentication to succeed using second secret")
	}
}

func TestSlackSignatureParseParamsUnknownField(t *testing.T) {
	p := SlackSignatureAuth{}
	if _, err := p.ParseParams(map[string]interface{}{"secrets": []string{"env:S"}, "extra": true}); err == nil {
		t.Fatal("expected error")
	}
}

func TestSlackSignatureInvalidParams(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	p := SlackSignatureAuth{}
	if p.Authenticate(context.Background(), r, struct{}{}) {
		t.Fatal("expected failure")
	}
}

type failPlugin struct{}

func (failPlugin) Prefix() string                               { return "fail" }
func (failPlugin) Load(context.Context, string) (string, error) { return "", errors.New("fail") }

func TestSlackSignatureSecretError(t *testing.T) {
	secrets.Register(failPlugin{})
	body := "body"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r := &http.Request{Header: http.Header{
		"X-Slack-Request-Timestamp": []string{ts},
		"X-Slack-Signature":         []string{"v0=" + strings.Repeat("a", 64)},
	}, Body: io.NopCloser(strings.NewReader(body))}
	p := SlackSignatureAuth{}
	cfg := &slackSigParams{Secrets: []string{"fail:oops"}, Version: "v0", SigHeader: "X-Slack-Signature", TimestampHeader: "X-Slack-Request-Timestamp", Tolerance: 300}
	if p.Authenticate(context.Background(), r, cfg) {
		t.Fatal("expected failure when secret load errors")
	}
}
func TestSlackSignatureStripAuthInvalidParams(t *testing.T) {
	hdr := http.Header{"X-Slack-Signature": []string{"sig"}, "X-Slack-Request-Timestamp": []string{"1"}}
	r := &http.Request{Header: hdr}
	p := SlackSignatureAuth{}
	p.StripAuth(r, nil)
	if r.Header.Get("X-Slack-Signature") == "" || r.Header.Get("X-Slack-Request-Timestamp") == "" {
		t.Fatal("headers should remain when params invalid")
	}
	p.StripAuth(r, struct{}{})
	if r.Header.Get("X-Slack-Signature") == "" || r.Header.Get("X-Slack-Request-Timestamp") == "" {
		t.Fatal("headers should remain when params wrong type")
	}
}

func BenchmarkSlackSignatureLargeBody(b *testing.B) {
	b.Setenv("SLACK_TEST_SECRET", "sample")
	plugin := SlackSignatureAuth{}
	cfg, err := plugin.ParseParams(map[string]any{"secrets": []string{"env:SLACK_TEST_SECRET"}})
	if err != nil {
		b.Fatal(err)
	}
	body := strings.Repeat("x", 1<<20)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte("sample"))
	io.WriteString(mac, "v0:"+ts+":"+body)
	req := &http.Request{Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
	req.Header.Set("X-Slack-Request-Timestamp", ts)
	req.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	if !plugin.Authenticate(b.Context(), req, cfg) {
		b.Fatal("invalid fixture")
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !plugin.Authenticate(b.Context(), req, cfg) {
			b.Fatal("did not verify")
		}
	}
}

func TestSlackSignatureRejectsAmbiguousInput(t *testing.T) {
	p := SlackSignatureAuth{}
	for field, value := range map[string]any{"sig_header": "Bad Header", "ts_header": "x-slack-signature", "version": "v0:", "tolerance": -5} {
		if _, err := p.ParseParams(map[string]any{"secrets": []string{"env:HOOK_KEY"}, field: value}); err == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
	t.Setenv("HOOK_KEY", "sample")
	cfg, err := p.ParseParams(map[string]any{"secrets": []string{"env:HOOK_KEY"}})
	if err != nil {
		t.Fatal(err)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	for _, ts := range []string{now, "+" + now, "0" + now, "0", "-1", strconv.FormatInt(time.Now().Unix()+900, 10)} {
		mac := hmac.New(sha256.New, []byte("sample"))
		io.WriteString(mac, "v0:"+ts+":payload")
		sig := "v0=" + hex.EncodeToString(mac.Sum(nil))
		for _, header := range []string{"X-Slack-Signature", "X-Slack-Request-Timestamp"} {
			r := &http.Request{Header: make(http.Header), Body: io.NopCloser(strings.NewReader("payload"))}
			r.Header.Set("X-Slack-Signature", sig)
			r.Header.Set("X-Slack-Request-Timestamp", ts)
			if ts == now {
				r.Header.Add(header, r.Header.Get(header))
			}
			if p.Authenticate(t.Context(), r, cfg) {
				t.Fatalf("accepted duplicate or invalid timestamp %q", ts)
			}
		}
	}
}
