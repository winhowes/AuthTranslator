package metrics

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGetResponseBody(t *testing.T) {
	body := "hello"
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(body))}
	data, err := GetResponseBody(resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(data) != body {
		t.Fatalf("expected body %q, got %q", body, string(data))
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("unexpected error reading reset body: %v", err)
	}
	if string(b) != body {
		t.Fatalf("expected reset body %q, got %q", body, string(b))
	}
}

func TestGetResponseBodyNil(t *testing.T) {
	if b, err := GetResponseBody(nil); err != nil || b != nil {
		t.Fatalf("expected nil body, nil err; got %v, %v", b, err)
	}
}

type errReadCloser struct {
	err     error
	closed  bool
	readCnt int
}

func (e *errReadCloser) Read(_ []byte) (int, error) {
	e.readCnt++
	return 0, e.err
}

func (e *errReadCloser) Close() error {
	e.closed = true
	return nil
}

func TestGetResponseBodyReadError(t *testing.T) {
	readErr := errors.New("read error")
	erc := &errReadCloser{err: readErr}
	resp := &http.Response{Body: erc}

	data, err := GetResponseBody(resp)
	if !errors.Is(err, readErr) {
		t.Fatalf("expected read error, got %v", err)
	}
	if data != nil {
		t.Fatalf("expected nil data on error, got %q", string(data))
	}
	if erc.closed {
		t.Fatalf("expected body not to be closed when read fails")
	}
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, readErr) {
		t.Fatalf("expected replay of read failure, got %v", err)
	}
	if err := resp.Body.Close(); err != nil || !erc.closed {
		t.Fatal("did not close original reader")
	}
	if erc.readCnt == 0 {
		t.Fatalf("expected reader to be invoked")
	}
}

func TestGetResponseBodyLeavesUpgradeStreamAlone(t *testing.T) {
	stream := &errReadCloser{err: errors.New("not an HTTP body")}
	resp := &http.Response{StatusCode: http.StatusSwitchingProtocols, Body: stream}
	if b, err := GetResponseBody(resp); err != nil || b != nil || stream.readCnt != 0 || stream.closed || resp.Body != stream {
		t.Fatal("metrics must not read, close, or replace a live upgrade stream")
	}
}

func TestResponseMetricsSkipStreamsAndOversizeHints(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		length int64
		want   error
	}{
		{"application/json", -1, nil},
		{"Text/Event-Stream; charset=utf-8", 25, nil},
		{"application/grpc+proto", 20, nil},
		{"application/json", MaxResponseBodySize + 1, ErrResponseTooLarge},
	} {
		r := &errReadCloser{err: errors.New("should not read")}
		resp := &http.Response{Body: r, ContentLength: tc.length, Header: http.Header{"Content-Type": {tc.kind}}}
		data, err := GetResponseBody(resp)
		if data != nil || !errors.Is(err, tc.want) || r.closed || r.readCnt != 0 || resp.Body != r {
			t.Errorf("%q length %d: unexpected inspection %v", tc.kind, tc.length, err)
		}
	}
}

type observedBody struct {
	io.Reader
	closes int
}

func (r *observedBody) Close() error { r.closes++; return nil }

func TestResponseSnapshotSharedAndBounded(t *testing.T) {
	for _, length := range []int{MaxResponseBodySize, MaxResponseBodySize + 100} {
		text := strings.Repeat("x", length)
		source := strings.NewReader(text)
		original := &observedBody{Reader: source}
		resp := &http.Response{ContentLength: 1, Body: original}
		a, first := GetResponseBody(resp)
		b, second := GetResponseBody(resp)
		if length == MaxResponseBodySize {
			if first != nil || second != nil || len(a) != length || len(b) != length || &a[0] != &b[0] || original.closes != 1 {
				t.Fatal("expected one shared, complete snapshot")
			}
		} else if !errors.Is(first, ErrResponseTooLarge) || !errors.Is(second, first) || a != nil || b != nil || original.closes != 0 || source.Len() != 99 {
			t.Fatalf("unexpected state after overflow: %v %v, remaining=%d", first, second, source.Len())
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != text || resp.ContentLength != 1 {
			t.Fatalf("forwarding changed after inspection: got %d bytes, %v", len(got), err)
		}
		if err := resp.Body.Close(); err != nil || original.closes != 1 {
			t.Fatal("unexpected number of closes")
		}
	}
}

type interruptedBody struct{ observedBody }

func (b *interruptedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestResponseMetricsReplayPartialFailure(t *testing.T) {
	original := &interruptedBody{observedBody{Reader: strings.NewReader("prefix")}}
	resp := &http.Response{ContentLength: 32, Body: original}
	for range 2 {
		if data, err := GetResponseBody(resp); data != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected failed snapshot, got %q, %v", data, err)
		}
	}
	got, err := io.ReadAll(resp.Body)
	if !errors.Is(err, io.ErrUnexpectedEOF) || string(got) != "prefix" || original.closes != 0 {
		t.Fatalf("lost partial reply or transport error: %q, %v", got, err)
	}
	if err := resp.Body.Close(); err != nil || original.closes != 1 {
		t.Fatal("missing close")
	}
}

func BenchmarkResponseMetricsThreeHooks(b *testing.B) {
	payload := strings.Repeat("a", 256<<10)
	for b.Loop() {
		resp := &http.Response{ContentLength: int64(len(payload)), Body: io.NopCloser(strings.NewReader(payload))}
		for range 3 {
			if data, err := GetResponseBody(resp); err != nil || len(data) != len(payload) {
				b.Fatal("invalid response")
			}
		}
		_ = resp.Body.Close()
	}
}
