package authplugins

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
)

// MaxBodySize bounds the request snapshot. GetBody may read one extra byte
// to detect a streaming overflow. A nonpositive value disables the limit.
var MaxBodySize int64 = 10 << 20 // 10MB

// ErrBodyTooLarge is returned when a request body exceeds MaxBodySize.
var ErrBodyTooLarge = errors.New("body too large")

// BodyEncoding returns the single supported content coding, or an empty
// string for unsupported or ambiguous input. Call this only when a plugin
// needs the decoded representation. Signatures use the original wire bytes.
func BodyEncoding(h http.Header) string {
	values := h.Values("Content-Encoding")
	switch len(values) {
	case 0:
		return "identity"
	case 1:
		switch strings.ToLower(strings.Trim(values[0], " \t")) {
		case "identity":
			return "identity"
		case "gzip", "x-gzip":
			return "gzip"
		}
	}
	return ""
}

type bodyKey struct{}

// The original stream remains responsible for Close, even on a read failure.
type replayBody struct {
	io.Reader
	io.Closer
}

type readFailure struct{ err error }

func (f readFailure) Read([]byte) (int, error) { return 0, f.err }

// Size small buffers for a typical single allocation. Never reserve a
// large buffer based solely on an untrusted Content-Length. The reader
// enforces the actual size limit regardless of the hint.
func readBody(reader io.Reader, hint int64) ([]byte, error) {
	if hint < bytes.MinRead || hint > 32<<10 {
		return io.ReadAll(reader)
	}
	var buf bytes.Buffer
	buf.Grow(int(hint) + bytes.MinRead)
	_, err := buf.ReadFrom(reader)
	return buf.Bytes(), err
}

// GetBody returns a shared, read-only snapshot of the request body. The
// proxy replays exactly the inspected bytes and closes the original stream.
func GetBody(r *http.Request) ([]byte, error) {
	if b, ok := r.Context().Value(bodyKey{}).([]byte); ok {
		return b, nil
	}

	if MaxBodySize > 0 && r.ContentLength > MaxBodySize {
		return nil, ErrBodyTooLarge
	}
	orig := r.Body
	if orig == nil || orig == http.NoBody {
		if r.ContentLength > 0 {
			return nil, io.ErrUnexpectedEOF
		}
		r.Body = http.NoBody
		return nil, nil
	}
	var reader io.Reader = orig
	if MaxBodySize > 0 && MaxBodySize < math.MaxInt64 {
		reader = io.LimitReader(orig, MaxBodySize+1)
	}

	b, err := readBody(reader, r.ContentLength)
	replay := &replayBody{Reader: bytes.NewReader(b), Closer: orig}
	r.Body = replay
	if err == nil && MaxBodySize > 0 && int64(len(b)) > MaxBodySize {
		// Only a limit violation leaves a potentially unread tail.
		replay.Reader = io.MultiReader(replay.Reader, orig)
		return nil, ErrBodyTooLarge
	}
	if err == nil && r.ContentLength > 0 && int64(len(b)) != r.ContentLength {
		err = errors.New("request body length differs from Content-Length")
	}
	if err != nil {
		// A second consumer must not mistake a partial read for success.
		replay.Reader = io.MultiReader(replay.Reader, readFailure{err})
		return nil, err
	}
	ctx := context.WithValue(r.Context(), bodyKey{}, b)
	*r = *r.WithContext(ctx)
	return b, nil
}

// SetBody replaces the request body and updates the cached body bytes used by
// GetBody.
func SetBody(r *http.Request, b []byte) error {
	if MaxBodySize > 0 && int64(len(b)) > MaxBodySize {
		return ErrBodyTooLarge
	}
	resetBody(r, append([]byte(nil), b...))
	return nil
}

// ReplaceBody uses a single allocation for the result and leaves the original
// body readable on failure. A successful change updates cached and replay data.
func ReplaceBody(r *http.Request, find, replacement []byte) error {
	if len(find) == 0 {
		return errors.New("missing body search value")
	}
	body, err := GetBody(r)
	if err != nil {
		return err
	}
	count := bytes.Count(body, find)
	if count == 0 {
		return nil
	}
	if growth := int64(len(replacement) - len(find)); MaxBodySize > 0 && growth > 0 && int64(count) > (MaxBodySize-int64(len(body)))/growth {
		return ErrBodyTooLarge
	}
	_ = r.Body.Close()
	resetBody(r, bytes.ReplaceAll(body, find, replacement))
	return nil
}

func resetBody(r *http.Request, body []byte) {
	r.Header.Del("Content-Length")
	r.Header.Del("Content-MD5")
	r.Header.Del("Digest")
	r.Header.Del("Content-Digest")
	r.Header.Del("Repr-Digest")
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	// Preserve replayability only when the request was already replayable.
	if r.GetBody != nil {
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	ctx := context.WithValue(r.Context(), bodyKey{}, body)
	*r = *r.WithContext(ctx)
}
