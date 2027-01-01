package authplugins

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
)

// MaxBodySize limits how many bytes GetBody will read. Applications may
// override this value to enforce a custom limit. A value of zero or negative
// disables the limit entirely.
var MaxBodySize int64 = 10 << 20 // 10MB

// ErrBodyTooLarge is returned when a request body exceeds MaxBodySize.
var ErrBodyTooLarge = errors.New("body too large")

type bodyKey struct{}

// GetBody returns the request body bytes while caching the result for
// subsequent calls. It also resets r.Body so callers can read it again.
type readCloseMulti struct {
	io.Reader
	io.Closer
}

func (rcm readCloseMulti) Close() error {
	if rcm.Closer != nil {
		return rcm.Closer.Close()
	}
	return nil
}

func GetBody(r *http.Request) ([]byte, error) {
	if b, ok := r.Context().Value(bodyKey{}).([]byte); ok {
		return b, nil
	}

	orig := r.Body
	if orig == nil {
		orig = http.NoBody
	}
	var reader io.Reader = orig
	if MaxBodySize > 0 && MaxBodySize < math.MaxInt64 {
		reader = io.LimitReader(orig, MaxBodySize+1)
	}

	b, err := io.ReadAll(reader)
	// restore the consumed bytes so callers can read the body even on error
	r.Body = &readCloseMulti{Reader: io.MultiReader(bytes.NewReader(b), orig), Closer: orig}
	if err != nil {
		return nil, err
	}
	if MaxBodySize > 0 && int64(len(b)) > MaxBodySize {
		return nil, ErrBodyTooLarge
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
