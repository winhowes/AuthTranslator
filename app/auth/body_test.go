package authplugins

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// errReadCloser simulates a failing input stream.
type errReadCloser struct{}

func (errReadCloser) Read(p []byte) (int, error) { return 0, errors.New("should not read") }
func (errReadCloser) Close() error               { return nil }

func TestGetBodyCachesAndResets(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBufferString("hello"))

	b, err := GetBody(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(b) != "hello" {
		t.Fatalf("expected body 'hello', got %q", string(b))
	}

	// Body should be reset so it can be read again
	rb, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("unexpected error reading body: %v", err)
	}
	if string(rb) != "hello" {
		t.Fatalf("expected body 'hello' after reset, got %q", string(rb))
	}

	// Reading a snapshot again works even after the stream reached EOF.
	b2, err := GetBody(r.WithContext(t.Context()))
	if err != nil {
		t.Fatalf("unexpected error on cached read: %v", err)
	}
	if string(b2) != "hello" || &b2[0] != &b[0] {
		t.Fatalf("expected the same cached snapshot, got %q", b2)
	}

	// A plugin replacing the stream must never see the old snapshot.
	r.Body = errReadCloser{}
	if data, err := GetBody(r); err == nil || data != nil {
		t.Errorf("masked a replacement stream error with %q", data)
	}
}

func TestSetBodyUpdatesCacheAndResetsBody(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBufferString("hello"))
	if _, err := GetBody(r); err != nil {
		t.Fatalf("unexpected setup error: %v", err)
	}

	if err := SetBody(r, []byte("updated")); err != nil {
		t.Fatalf("unexpected set body error: %v", err)
	}

	cached, err := GetBody(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(cached) != "updated" {
		t.Fatalf("expected cached body 'updated', got %q", string(cached))
	}
	readBack, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("unexpected read error: %v", err)
	}
	if string(readBack) != "updated" {
		t.Fatalf("expected request body 'updated', got %q", string(readBack))
	}
	if r.ContentLength != int64(len("updated")) {
		t.Fatalf("expected content length %d, got %d", len("updated"), r.ContentLength)
	}
}

func TestSetBodyPreservesMaxBodySize(t *testing.T) {
	old := MaxBodySize
	MaxBodySize = 5
	defer func() { MaxBodySize = old }()

	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBufferString("hello"))
	if err := SetBody(r, []byte("abcdef")); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestGetBodyReadError(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
	r.Body = errReadCloser{}

	if _, err := GetBody(r); err == nil {
		t.Fatal("expected error reading body")
	}
}

func TestGetBodyTooLarge(t *testing.T) {
	large := make([]byte, MaxBodySize+1)
	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBuffer(large))
	if _, err := GetBody(r); err == nil {
		t.Fatal("expected error for large body")
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("error reading body after failure: %v", err)
	}
	if len(b) != len(large) {
		t.Fatalf("expected body length %d, got %d", len(large), len(b))
	}
}

func TestGetBodyCustomLimit(t *testing.T) {
	old := MaxBodySize
	MaxBodySize = 5
	defer func() { MaxBodySize = old }()

	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBufferString("abcdef"))
	if _, err := GetBody(r); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestGetBodyUnlimited(t *testing.T) {
	old := MaxBodySize
	large := make([]byte, int(old+1))
	MaxBodySize = 0
	defer func() { MaxBodySize = old }()

	r := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewBuffer(large))
	b, err := GetBody(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(b) != len(large) {
		t.Fatalf("expected body length %d, got %d", len(large), len(b))
	}
}

// closeTracker records whether Close was called on the underlying body.
type closeTracker struct{ closed bool }

func (ct *closeTracker) Read(p []byte) (int, error) { return 0, io.EOF }
func (ct *closeTracker) Close() error               { ct.closed = true; return nil }

func TestGetBodyPreservesClose(t *testing.T) {
	ct := &closeTracker{}
	r := &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "http", Host: "example.com"}, Body: ct, Header: http.Header{}}
	if _, err := GetBody(r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ct.closed {
		t.Fatal("body closed prematurely")
	}
	if err := r.Body.Close(); err != nil {
		t.Fatalf("close error: %v", err)
	}
	if !ct.closed {
		t.Fatal("underlying body not closed")
	}
}

func TestGetBodySizeHint(t *testing.T) {
	prev := MaxBodySize
	t.Cleanup(func() { MaxBodySize = prev })
	MaxBodySize = 2048
	for _, tc := range []struct {
		size int
		hint int64
	}{
		{512, 512}, {2048, 2048}, {2048, 512}, {512, 2048}, {2049, 512},
	} {
		data := bytes.Repeat([]byte{'x'}, tc.size)
		r := httptest.NewRequest("POST", "/", bytes.NewReader(data))
		r.ContentLength = tc.hint
		b, err := GetBody(r)
		replay, readErr := io.ReadAll(r.Body)
		if !bytes.Equal(replay, data) {
			t.Fatalf("size %d hint %d: replayed %d bytes", tc.size, tc.hint, len(replay))
		}
		switch {
		case int64(tc.size) > MaxBodySize:
			if err != ErrBodyTooLarge || readErr != nil {
				t.Errorf("overflow: %v, %v", err, readErr)
			}
		case int64(tc.size) != tc.hint:
			if err == nil || readErr != err || b != nil {
				t.Errorf("mismatched length: %v, %v", err, readErr)
			}
		default:
			if err != nil || readErr != nil || !bytes.Equal(b, data) {
				t.Errorf("length %d: %v, %v", tc.size, err, readErr)
			}
		}
	}
	if _, err := GetBody(&http.Request{ContentLength: 1, Body: http.NoBody}); err != io.ErrUnexpectedEOF {
		t.Fatal("accepted missing request body")
	}
}

func TestGetBodyNilBody(t *testing.T) {
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: "example.com"}}
	b, err := GetBody(r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(b) != 0 {
		t.Fatalf("expected empty body, got %q", string(b))
	}
	if r.Body == nil || r.Body.Close() != nil {
		t.Fatal("missing body should be safe to close")
	}
}

func TestSetBodyUpdatesReplay(t *testing.T) {
	r, err := http.NewRequest(http.MethodPut, "https://example.com", bytes.NewBufferString("old"))
	if err != nil {
		t.Fatal(err)
	}
	if err = SetBody(r, []byte("new")); err != nil {
		t.Fatal(err)
	}
	replay, err := r.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	got, err := io.ReadAll(replay)
	if err != nil || string(got) != "new" {
		t.Fatalf("replayed stale body %q: %v", got, err)
	}
}

func TestReplaceBody(t *testing.T) {
	old := MaxBodySize
	MaxBodySize = 8
	t.Cleanup(func() { MaxBodySize = old })
	r, err := http.NewRequest("POST", "http://fixture/", bytes.NewReader([]byte("axa")))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Length", "3")
	r.Header.Set("Content-Digest", "old")
	if err := ReplaceBody(r, nil, nil); err == nil {
		t.Fatal("accepted empty needle")
	}
	if err := ReplaceBody(&http.Request{Body: errReadCloser{}}, []byte("x"), nil); err == nil {
		t.Fatal("ignored read error")
	}
	if err := ReplaceBody(r, []byte("a"), []byte("1234")); err != ErrBodyTooLarge {
		t.Fatal("ignored expansion limit")
	}
	if err := ReplaceBody(r, []byte("b"), nil); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceBody(r, []byte("a"), []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("Content-Length") != "" || r.Header.Get("Content-Digest") != "" || r.ContentLength != 7 {
		t.Fatal("stale length")
	}
	body, err := GetBody(r)
	if err != nil || string(body) != "abcxabc" {
		t.Fatalf("unexpected cache %q", body)
	}
	replay, err := r.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	for _, stream := range []io.Reader{replay, r.Body} {
		b, err := io.ReadAll(stream)
		if err != nil || !bytes.Equal(b, body) {
			t.Fatal("cache and body disagree")
		}
	}
}

func TestGetBodyMaximumLimit(t *testing.T) {
	prev := MaxBodySize
	t.Cleanup(func() { MaxBodySize = prev })
	MaxBodySize = math.MaxInt64
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString("preserve me"))
	body, err := GetBody(r)
	if err != nil || string(body) != "preserve me" {
		t.Fatalf("body at maximum configured limit = %q, %v", body, err)
	}
}

func BenchmarkGetBody(b *testing.B) {
	for _, tc := range []struct {
		name     string
		size     int
		declared int64
		want     error
	}{
		{"empty", 0, 0, nil},
		{"small", 256, 256, nil},
		{"16KiB", 16 << 10, 16 << 10, nil},
		{"1MiB", 1 << 20, 1 << 20, nil},
		{"stream", 1 << 20, -1, nil},
		{"over-limit", int(MaxBodySize + 1), MaxBodySize + 1, ErrBodyTooLarge},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := make([]byte, tc.size)
			b.ReportAllocs()
			for b.Loop() {
				req := http.Request{Body: http.NoBody, ContentLength: tc.declared}
				if tc.size > 0 {
					req.Body = io.NopCloser(bytes.NewReader(body))
				}
				data, err := GetBody(&req)
				if err != tc.want || err == nil && len(data) != tc.size {
					b.Fatalf("read %d bytes: %v", len(data), err)
				}
				req.Body.Close()
			}
		})
	}
}

// Return a complete chunk and its terminal status in a single call. The
// proxy must not consult the source again after a terminal read.
type terminalBody struct {
	err    error
	reads  int
	closed bool
}

func (b *terminalBody) Read(p []byte) (int, error) {
	b.reads++
	if b.reads == 1 {
		return copy(p, "first"), b.err
	}
	return copy(p, "later"), io.EOF
}

func (b *terminalBody) Close() error {
	b.closed = true
	return nil
}

func TestGetBodyReplaysTerminalRead(t *testing.T) {
	for _, terminal := range []error{io.EOF, io.ErrUnexpectedEOF} {
		source := &terminalBody{err: terminal}
		r := &http.Request{Body: source, ContentLength: -1}
		checked, err := GetBody(r)
		var want error
		if terminal != io.EOF {
			want = terminal
		}
		if err != want || err == nil && string(checked) != "first" {
			t.Fatalf("body check = %q, %v", checked, err)
		}
		replay, err := io.ReadAll(r.Body)
		if err != want || string(replay) != "first" || source.reads != 1 {
			t.Errorf("replay = %q, %v after %d source reads", replay, err, source.reads)
		}
		if data, err := GetBody(r); err != want || want != nil && data != nil {
			t.Errorf("lost terminal status after replay: %q, %v", data, err)
		}
		if err := r.Body.Close(); err != nil || !source.closed {
			t.Fatal("source not closed")
		}
	}
}

func TestGetBodyLengthLimits(t *testing.T) {
	previous := MaxBodySize
	t.Cleanup(func() { MaxBodySize = previous })
	MaxBodySize = 5
	source := &terminalBody{err: io.EOF}
	r := &http.Request{Body: source, ContentLength: 6}
	if _, err := GetBody(r); err != ErrBodyTooLarge || source.reads != 0 || r.Body != source {
		t.Fatalf("large declared length: %v after %d reads", err, source.reads)
	}
	for _, hint := range []int64{-1, 0, 2, 5} {
		r := httptest.NewRequest("POST", "/", bytes.NewBufferString("abcdefghi"))
		r.ContentLength = hint
		if _, err := GetBody(r); err != ErrBodyTooLarge {
			t.Fatalf("length %d: %v", hint, err)
		}
		replay, err := io.ReadAll(r.Body)
		if err != nil || string(replay) != "abcdefghi" {
			t.Errorf("length %d: replay=%q, %v", hint, replay, err)
		}
	}
}

func TestBodyEncoding(t *testing.T) {
	for _, tc := range []struct {
		headers []string
		want    string
	}{
		{nil, "identity"}, {[]string{"Identity"}, "identity"}, {[]string{" gzip\t"}, "gzip"},
		{[]string{"X-GZip"}, "gzip"}, {[]string{"gzip", "identity"}, ""},
		{[]string{"gzip, gzip"}, ""}, {[]string{"br"}, ""}, {[]string{""}, ""},
	} {
		if got := BodyEncoding(http.Header{"Content-Encoding": tc.headers}); got != tc.want {
			t.Errorf("BodyEncoding(%v)=%q want %q", tc.headers, got, tc.want)
		}
	}
}

func TestSetBodyOwnsReplacement(t *testing.T) {
	source := &closeTracker{}
	r := &http.Request{Body: source}
	if _, err := GetBody(r); err != nil {
		t.Fatal(err)
	}
	input := []byte("replacement")
	if err := SetBody(r, input); err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	got, err := GetBody(r)
	if err != nil || string(got) != "replacement" || !source.closed || r.GetBody != nil {
		t.Fatalf("replaced stream=%q, closed=%v, retryable=%v, error=%v", got, source.closed, r.GetBody != nil, err)
	}
}

func compressedRequest(t testing.TB, wire []byte) *http.Request {
	t.Helper()
	r, err := http.NewRequest("POST", "https://fixture/", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Encoding", "x-gzip")
	r.Header.Set("Content-Digest", "original")
	return r
}

func TestReplaceGzipBody(t *testing.T) {
	var input bytes.Buffer
	z := gzip.NewWriter(&input)
	z.Name = "original.json"
	if _, err := io.WriteString(z, "read KEY"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	r := compressedRequest(t, input.Bytes())
	original := r.Body
	first, err := DecodedBody(r)
	if err != nil || string(first) != "read KEY" {
		t.Fatal("initial inspection failed")
	}
	again, err := DecodedBody(r)
	if err != nil || len(again) != len(first) || &first[0] != &again[0] {
		t.Fatal("inflated the body twice")
	}
	for _, find := range []string{"absent", "KEY"} {
		if err := ReplaceBody(r, []byte(find), []byte("KEY")); err != nil {
			t.Fatal(err)
		}
		raw, err := GetBody(r)
		if err != nil || !bytes.Equal(raw, input.Bytes()) || r.Header.Get("Content-Digest") != "original" {
			t.Fatal("unchanged body lost its encoding or digest")
		}
	}
	if err := ReplaceBody(r, []byte("KEY"), []byte("temporary")); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceBody(r, []byte("temporary"), []byte("value")); err != nil {
		t.Fatal(err)
	}
	got, err := DecodedBody(r)
	if err != nil || string(got) != "read value" || string(first) != "read KEY" || r.Body == original {
		t.Fatal("stale decoded bytes or mutated snapshot")
	}
	if r.Header.Get("Content-Digest") != "" || r.Header.Get("Content-Encoding") != "x-gzip" {
		t.Fatal("stale digest or wrong coding")
	}
	raw, err := GetBody(r)
	if err != nil || int64(len(raw)) != r.ContentLength {
		t.Fatal("wrong encoded length")
	}
	retry, err := r.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer retry.Close()
	for _, stream := range []io.Reader{r.Body, retry} {
		wire, err := io.ReadAll(stream)
		if err != nil || !bytes.Equal(wire, raw) {
			t.Fatal("changed payload differs from signed bytes")
		}
		reader, err := gzip.NewReader(bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || string(plain) != "read value" {
			t.Fatal("invalid rewritten gzip")
		}
	}
	if r.Body.(*replayBody).decoded != nil {
		t.Error("retained inflated data while forwarding")
	}
}

func TestGzipBodyErrorsPreserveWire(t *testing.T) {
	old := MaxBodySize
	t.Cleanup(func() { MaxBodySize = old })
	const size = 4096
	plain := bytes.Repeat([]byte{'a'}, size)
	wire, err := encodeGzip(plain)
	if err != nil {
		t.Fatal(err)
	}
	// The wire input, even with two members, must fit. Otherwise the
	// encoded size check could mask the specific errors being exercised.
	if len(wire)*2 >= size {
		t.Fatal("fixture does not compress enough")
	}
	MaxBodySize = size
	unsupported := compressedRequest(t, wire)
	unsupported.Header.Set("Content-Encoding", "br")
	original := unsupported.Body
	if _, err := DecodedBody(unsupported); !errors.Is(err, ErrUnsupportedEncoding) || unsupported.Body != original {
		t.Error("read unsupported content")
	}
	if _, err := DecodedBody(compressedRequest(t, nil)); err == nil {
		t.Fatal("missing gzip member")
	}
	for _, data := range [][]byte{wire[:3], wire[:len(wire)-1], append(bytes.Clone(wire), 0), append(bytes.Clone(wire), wire...)} {
		r := compressedRequest(t, data)
		if err := ReplaceBody(r, plain, nil); err == nil || errors.Is(err, ErrBodyTooLarge) {
			t.Errorf("expected an invalid member, got %v", err)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, data) || r.Header.Get("Content-Digest") != "original" {
			t.Fatal("failed edit changed the input")
		}
	}
	incompressible := make([]byte, size)
	// Deterministic test data. The result fits the decoded limit exactly.
	_, _ = rand.NewChaCha8([32]byte{}).Read(incompressible)
	for _, tc := range []struct {
		name        string
		limit       int64
		replacement []byte
	}{
		{"decoded input", size - 1, nil},
		{"decoded replacement", size, bytes.Repeat([]byte{'b'}, size+1)},
		{"encoded result", size, incompressible},
	} {
		MaxBodySize = tc.limit
		r := compressedRequest(t, wire)
		if err := ReplaceBody(r, plain, tc.replacement); !errors.Is(err, ErrBodyTooLarge) {
			t.Errorf("%s: expected size failure, got %v", tc.name, err)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, wire) || r.Header.Get("Content-Digest") != "original" {
			t.Fatal("size failure changed original request")
		}
	}
	MaxBodySize = 1
	if _, err := encodeGzip(nil); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatal("gzip header exceeded limit")
	}
	MaxBodySize = 0
	if err := ReplaceBody(compressedRequest(t, wire), plain, []byte(strings.Repeat("z", 1000))); err != nil {
		t.Fatal(err)
	}
}

func FuzzGzipReplacement(f *testing.F) {
	f.Add([]byte("first + first"), []byte("first"), []byte("second"))
	f.Add([]byte("do not change"), []byte("absent"), []byte("secret"))
	f.Add([]byte("aaaaa"), []byte("aa"), []byte{})
	f.Add([]byte{}, []byte{0}, []byte{1})
	f.Fuzz(func(t *testing.T, plain, find, repl []byte) {
		if len(find) == 0 || len(plain) > 8192 || len(repl) > 128 || len(find) > 128 {
			t.Skip()
		}
		wire, err := encodeGzip(plain)
		if err != nil {
			t.Fatal(err)
		}
		r := compressedRequest(t, wire)
		if err := ReplaceBody(r, find, repl); err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || int64(len(raw)) != r.ContentLength {
			t.Fatal("invalid wire length")
		}
		z, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer z.Close()
		got, err := io.ReadAll(z)
		want := bytes.ReplaceAll(plain, find, repl)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("replacement differs after decompression")
		}
		if bytes.Equal(want, plain) && !bytes.Equal(raw, wire) {
			t.Fatal("unchanged plaintext altered the wire")
		}
	})
}
