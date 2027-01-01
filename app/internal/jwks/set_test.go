package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testSet(f roundTrip) *Set {
	return NewWithClient("https://keys.example.test/certs", "RS256", func() (*http.Client, error) {
		return &http.Client{Transport: f}, nil
	})
}

func jwksForKey(pub *rsa.PublicKey, kid string) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBytes := make([]byte, 0)
	e := pub.E
	for e > 0 {
		eBytes = append([]byte{byte(e % 256)}, eBytes...)
		e /= 256
	}
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)
	return fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"%s","alg":"RS256","n":"%s","e":"%s"}]}`, kid, n, eStr)
}

func signingKeysReply(jwks, cc string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {cc}}, Body: io.NopCloser(strings.NewReader(jwks))}
}

func TestKeyFreshness(t *testing.T) {
	now := time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)
	format := func(delta time.Duration) string { return now.Add(delta).Format(http.TimeFormat) }
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    time.Duration
	}{
		{"default", nil, time.Hour},
		{"age", http.Header{"Cache-Control": {`public, MAX-AGE = "900"`}, "Age": {"60"}}, 840 * time.Second},
		{"date", http.Header{"Cache-Control": {"max-age=120"}, "Date": {format(-time.Minute)}, "Age": {"10"}}, time.Minute},
		{"expiry", http.Header{"Expires": {format(10 * time.Minute)}, "Age": {"45"}}, 555 * time.Second},
		{"precedence", http.Header{"Cache-Control": {"max-age=80"}, "Expires": {format(time.Hour)}}, 80 * time.Second},
		{"bounded", http.Header{"Cache-Control": {"max-age=4294967295"}}, 24 * time.Hour},
		{"no cache", http.Header{"Cache-Control": {"max-age=1000", "No-Cache"}}, 0},
		{"no store", http.Header{"Cache-Control": {"NO-STORE, public"}}, 0},
		{"zero", http.Header{"Cache-Control": {"max-age=0"}}, 0},
		{"stale", http.Header{"Cache-Control": {"max-age=120"}, "Age": {"120"}}, 0},
		{"conflict", http.Header{"Cache-Control": {"max-age=15", "max-age=120"}}, 0},
		{"overflow", http.Header{"Cache-Control": {"max-age=99999999999999999"}}, 0},
		{"partial", http.Header{"Cache-Control": {"max-age=120oops"}}, 0},
		{"invalid age", http.Header{"Age": {"oops"}}, 0},
		{"repeated age", http.Header{"Age": {"1", "3"}}, 0},
		{"invalid expires", http.Header{"Expires": {"0"}}, 0},
		{"repeated expires", http.Header{"Expires": {format(time.Minute), format(time.Hour)}}, 0},
		{"past", http.Header{"Expires": {format(-time.Second)}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyExpiry(tc.headers, now, now).Sub(now); got != tc.want {
				t.Errorf("lifetime %s, want %s", got, tc.want)
			}
		})
	}
	if got := keyExpiry(http.Header{"Age": {"40"}, "Cache-Control": {"max-age=60"}}, now.Add(-2*time.Second), now); !got.Equal(now.Add(18 * time.Second)) {
		t.Error("network latency was not counted")
	}
}

func TestKeyRevalidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "known")
	record := strings.TrimSuffix(strings.TrimPrefix(jwks, `{"keys":[`), "]}")
	duplicate := `{"keys":[` + record + "," + record + `]}`
	calls := 0
	set := testSet(func(*http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			return signingKeysReply(duplicate, "max-age=3600"), nil
		case 2, 3:
			return signingKeysReply(jwks, "max-age=3600, no-store"), nil
		case 4:
			return signingKeysReply(jwks, "max-age=60"), nil
		default:
			return nil, fmt.Errorf("provider unavailable")
		}
	})
	if _, err := set.Lookup(t.Context(), "known"); err == nil {
		t.Fatal("ambiguous key set accepted")
	}
	for range 2 {
		if _, err := set.Lookup(t.Context(), "known"); err != nil {
			t.Fatal(err)
		}
		if set.keys != nil {
			t.Fatal("retained a no-store key set")
		}
	}
	if _, err := set.Lookup(t.Context(), "missing"); err != errUnknownKey {
		t.Fatalf("expected missing key, got %v", err)
	}
	if _, err := set.refreshKey(t.Context(), "known"); err != nil {
		t.Fatal("lost completed refresh")
	}
	if _, err := set.Lookup(t.Context(), "other"); err != errUnknownKey || calls != 4 {
		t.Fatal("refetched for an unknown key during cooldown")
	}
	set.nextMiss = time.Now().Add(-time.Second)
	if _, err := set.Lookup(t.Context(), "missing"); err == nil || calls != 5 {
		t.Fatal("miss after cooldown did not attempt refresh")
	}
	if _, err := set.Lookup(t.Context(), "other"); err != errUnknownKey || calls != 5 {
		t.Fatal("retry storm after failed rotation refresh")
	}
	if _, err := set.Lookup(t.Context(), "known"); err != nil || calls != 5 {
		t.Fatal("early refresh discarded a fresh known key")
	}
	set.expiry = time.Now().Add(-time.Second)
	if _, err := set.Lookup(t.Context(), "known"); err == nil || calls != 6 {
		t.Fatal("accepted a stale key after failed refresh")
	}
}

func TestConcurrentKeyRefresh(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "shared")
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		set := testSet(func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				close(started)
				<-r.Context().Done()
				return nil, r.Context().Err()
			case 2:
				<-release
				return signingKeysReply(jwks, "max-age=900"), nil
			default:
				return nil, fmt.Errorf("redundant refresh")
			}
		})
		lookup := func(ctx context.Context, result chan<- error) {
			got, err := set.Lookup(ctx, "shared")
			if err == nil && !key.PublicKey.Equal(got) {
				err = fmt.Errorf("wrong key")
			}
			result <- err
		}
		first, cancelFirst := context.WithCancel(t.Context())
		defer cancelFirst()
		owner := make(chan error, 1)
		go lookup(first, owner)
		<-started
		const workers = 64
		results := make(chan error, workers)
		for range workers {
			go lookup(t.Context(), results)
		}
		waiting, cancel := context.WithCancel(t.Context())
		waiter := make(chan error, 1)
		go lookup(waiting, waiter)
		synctest.Wait()
		cancel()
		if err := <-waiter; err != context.Canceled {
			t.Fatal("waiter did not cancel", err)
		}
		cancelFirst()
		if err := <-owner; err != context.Canceled {
			t.Fatal("owner did not cancel", err)
		}
		synctest.Wait()
		close(release)
		for range workers {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		if calls.Load() != 2 {
			t.Fatalf("expected one canceled and one shared refresh, got %d", calls.Load())
		}
	})
}

func TestKeyEndpointBoundaries(t *testing.T) {
	unavailable := NewWithClient("https://keys.example.test", "RS256", func() (*http.Client, error) {
		return nil, io.ErrUnexpectedEOF
	})
	if _, err := unavailable.Lookup(t.Context(), "issuer"); err != io.ErrUnexpectedEOF {
		t.Fatalf("provider setup failure lost: %v", err)
	}
	if _, err := New("://", "RS256").Lookup(t.Context(), "missing"); err == nil {
		t.Fatal("accepted malformed endpoint")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jwksForKey(&key.PublicKey, "issuer")
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weak := jwksForKey(&short.PublicKey, "weak")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
		case "/failure":
			w.WriteHeader(503)
			fmt.Fprint(w, jwks)
		case "/oversized":
			fmt.Fprint(w, strings.Repeat(" ", 1<<20)+jwks)
		case "/wrong-alg":
			fmt.Fprint(w, strings.ReplaceAll(jwks, "RS256", "PS256"))
		case "/weak":
			fmt.Fprint(w, weak)
		case "/duplicate":
			fmt.Fprint(w, strings.Replace(jwks, `"kid"`, `"k\u0069d":"unexpected","kid"`, 1))
		case "/wrong-case":
			fmt.Fprint(w, strings.Replace(jwks, `"keys"`, `"KEYS"`, 1))
		case "/valid":
			fmt.Fprint(w, jwks)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer ts.Close()

	for _, path := range []string{"/redirect", "/failure", "/oversized", "/wrong-alg", "/weak", "/duplicate", "/wrong-case"} {
		if _, err := New(ts.URL+path, "RS256").Lookup(t.Context(), "issuer"); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := New(ts.URL+"/valid", "RS256").Lookup(ctx, "waiting"); err != context.Canceled {
		t.Error("waiter ignored cancellation", err)
	}
}

type failedBody struct{ io.ReadCloser }

func (failedBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestKeyProviderReadError(t *testing.T) {
	set := testSet(func(*http.Request) (*http.Response, error) {
		r := signingKeysReply("", "")
		r.Body = failedBody{r.Body}
		return r, nil
	})
	if _, err := set.Lookup(t.Context(), "issuer"); err == nil {
		t.Fatal("accepted incomplete key set")
	}
}

func TestKeyProviderLifetime(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body := jwksForKey(&key.PublicKey, "key")
	for _, tc := range []struct {
		name, control string
		ttl           time.Duration
	}{
		{"max age", "public, max-age=60", time.Minute},
		{"malformed", "max-age=nope", 0},
		{"expires", "", 90 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				set := testSet(func(*http.Request) (*http.Response, error) {
					calls++
					r := signingKeysReply(body, tc.control)
					r.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
					r.Header.Set("Expires", time.Now().Add(90*time.Minute).UTC().Format(http.TimeFormat))
					return r, nil
				})
				check := func(want int) {
					t.Helper()
					got, err := set.Lookup(t.Context(), "key")
					if err != nil || !key.PublicKey.Equal(got) || calls != want {
						t.Fatalf("got %d fetches, want %d, error %v", calls, want, err)
					}
				}
				check(1)
				if tc.ttl > 0 {
					time.Sleep(tc.ttl - time.Nanosecond)
					check(1)
					time.Sleep(time.Nanosecond)
				}
				check(2)
			})
		})
	}
}

func TestKeySetSelection(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body := jwksForKey(&key.PublicKey, "key")
	record := strings.TrimSuffix(strings.TrimPrefix(body, `{"keys":[`), "]}")
	other := strings.Replace(record, `"key"`, `"other"`, 1)
	two := `{"keys":[` + record + "," + other + `]}`
	for _, tc := range []struct {
		name, body, alg, id string
		ok                  bool
	}{
		{"one candidate", body, "RS256", "", true},
		{"no id", strings.Replace(body, `"kid":"key",`, "", 1), "RS256", "", true},
		{"no id and unexpected request", strings.Replace(body, `"kid":"key",`, "", 1), "RS256", "other", false},
		{"exact match", two, "RS256", "other", true},
		{"multiple candidates", two, "RS256", "", false},
		{"unknown", body, "RS256", "other", false},
		{"case sensitive", body, "RS256", "KEY", false},
		{"pin algorithm", body, "PS256", "key", false},
		{"no declared algorithm", strings.Replace(body, `"alg":"RS256",`, "", 1), "PS256", "key", true},
		{"signature and encryption", strings.Replace(two, `"kid":"key"`, `"use":"enc","kid":"key"`, 1), "RS256", "", true},
		{"empty", `{"keys":[]}`, "RS256", "key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := parseKeys([]byte(tc.body), tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			if found := keys[tc.id]; (found != nil) != tc.ok || tc.ok && !key.PublicKey.Equal(found) {
				t.Fatal("wrong key selection")
			}
		})
	}
}

func BenchmarkPublishedKeyLookup(b *testing.B) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	body := jwksForKey(&key.PublicKey, "current")
	var calls atomic.Int32
	set := testSet(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return signingKeysReply(body, "max-age=300"), nil
	})
	if _, err := set.Lookup(b.Context(), "current"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := set.Lookup(b.Context(), "current"); err != nil {
			b.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		b.Fatal("unexpected network request")
	}
}

func TestVerificationKeyTypes(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	for alg, curve := range curves {
		t.Run(alg, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := key.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			width := (len(encoded) - 1) / 2
			jwk := keyFields{"kty": "EC", "crv": curve.Params().Name, "x": encode(encoded[1 : width+1]), "y": encode(encoded[width+1:])}
			if !key.PublicKey.Equal(jwk.publicKey(alg)) {
				t.Fatal("EC public key changed")
			}
			jwk["x"] = encode(make([]byte, width-1))
			if jwk.publicKey(alg) != nil {
				t.Fatal("accepted truncated point")
			}
			jwk["x"], jwk["y"] = encode(make([]byte, width)), encode(make([]byte, width))
			if jwk.publicKey(alg) != nil {
				t.Fatal("accepted an invalid point")
			}
		})
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := keyFields{"kty": "OKP", "crv": "Ed25519", "x": encode(pub)}
	if !pub.Equal(ed.publicKey("EdDSA")) {
		t.Fatal("Ed25519 public key changed")
	}
	for _, alg := range []string{"HS256", "RS256", "ES256"} {
		if ed.publicKey(alg) != nil {
			t.Fatalf("accepted Ed25519 key for %s", alg)
		}
	}
	ed["x"] = encode(pub[:len(pub)-1])
	if ed.publicKey("EdDSA") != nil {
		t.Fatal("accepted short key")
	}
}

func TestKeyMetadataAndEncoding(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	record := jwksForKey(&key.PublicKey, "key")
	for _, tc := range []struct {
		name, field string
		ok          bool
	}{
		{"can verify", `"key_ops":["verify"],"use":"sig"`, true},
		{"sign only", `"key_ops":["sign"]`, false},
		{"for encryption", `"use":"enc"`, false},
		{"private", `"d":"private"`, false},
		{"invalid operations", `"key_ops":"verify"`, false},
		{"public", `"use":"sig"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(record, `"kid"`, tc.field+`,"kid"`, 1)
			keys, err := parseKeys([]byte(body), "RS256")
			if err != nil || (keys["key"] != nil) != tc.ok {
				t.Fatal("wrong key eligibility", err)
			}
		})
	}
	for _, body := range []string{
		`{"keys":[{"kty":"RSA","kid":"key","n":"!!","e":"!!"}]}`,
		strings.Replace(record, `"AQAB"`, `"!!"`, 1),
		strings.Replace(record, `"AQAB"`, `"AQAAAAE"`, 1),
		strings.Replace(record, `"key"`, `null`, 1),
		strings.Replace(record, `"key"`, `1234`, 1),
		strings.Replace(record, `"RS256"`, `null`, 1),
		strings.Replace(record, `"RSA"`, `"oct"`, 1),
	} {
		keys, err := parseKeys([]byte(body), "RS256")
		if err != nil || len(keys) != 0 {
			t.Fatal("bad key retained", err)
		}
	}
	for _, invalid := range []string{"notjson", `{"keys":null}`, `{"keys":[],"keys":[]}`, `{"Keys":[]}`, `{"keys":[]}{}`} {
		if _, err := parseKeys([]byte(invalid), "RS256"); err == nil {
			t.Fatal("accepted malformed key response")
		}
	}
}
