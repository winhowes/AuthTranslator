package metrics

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
)

// MaxResponseBodySize is the largest response inspected by metrics hooks.
const MaxResponseBodySize = 1 << 20

var ErrResponseTooLarge = errors.New("response too large for metrics")

type inspectedBody struct {
	io.Reader
	closer io.Closer
	data   []byte
	err    error
}

func (b *inspectedBody) Close() error {
	if b.closer != nil {
		return b.closer.Close()
	}
	return nil
}

type readFailure struct{ err error }

func (f readFailure) Read([]byte) (int, error) { return 0, f.err }

// GetResponseBody returns a read-only snapshot shared by metrics hooks and
// leaves the response readable by the proxy. A nil snapshot and nil error
// indicates a missing body or a stream that must not be buffered.
func GetResponseBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody || resp.StatusCode == http.StatusSwitchingProtocols || resp.ContentLength < 0 {
		return nil, nil
	}
	if body, ok := resp.Body.(*inspectedBody); ok {
		return body.data, body.err
	}
	kind, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "text/event-stream" || strings.HasPrefix(kind, "application/grpc") {
		return nil, nil
	}
	if resp.ContentLength > MaxResponseBodySize {
		return nil, ErrResponseTooLarge
	}

	orig := resp.Body
	// Leave room for ReadFrom's final EOF probe without growing and
	// copying a correctly sized response.
	var buf bytes.Buffer
	buf.Grow(int(resp.ContentLength) + bytes.MinRead)
	_, err := buf.ReadFrom(io.LimitReader(orig, MaxResponseBodySize+1))
	data := buf.Bytes()
	if err != nil || len(data) > MaxResponseBodySize {
		// Replay both the consumed prefix and the original failure. If the
		// length hint was too small, stream the remaining bytes normally.
		var tail io.Reader = orig
		if err != nil {
			tail = readFailure{err}
		} else {
			err = ErrResponseTooLarge
		}
		resp.Body = &inspectedBody{
			Reader: io.MultiReader(bytes.NewReader(data), tail),
			closer: orig, err: err,
		}
		return nil, err
	}

	_ = orig.Close()
	resp.Body = &inspectedBody{Reader: bytes.NewReader(data), data: data}
	return data, nil
}
