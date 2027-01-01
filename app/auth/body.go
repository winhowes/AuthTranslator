package authplugins

import (
	"bytes"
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

// Bind a snapshot to its stream. Replacing r.Body must invalidate any
// earlier snapshot, even if the request context is unchanged. The original
// stream remains responsible for Close, including after read failures.
type replayBody struct {
	io.Reader
	io.Closer
	wire    []byte
	err     error
	decoded []byte // Only populated when inspecting a gzip representation.
}

func (b *replayBody) Read(p []byte) (int, error) {
	// Once forwarding starts we no longer need to retain the inflated copy.
	b.decoded = nil
	return b.Reader.Read(p)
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
	if replay, ok := r.Body.(*replayBody); ok {
		return replay.wire, replay.err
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
	var tail io.Reader
	switch {
	case err != nil:
		tail = readFailure{err}
	case MaxBodySize > 0 && int64(len(b)) > MaxBodySize:
		// Only a limit violation can leave an unread tail at the source.
		err, tail = ErrBodyTooLarge, orig
	case r.ContentLength > 0 && int64(len(b)) != r.ContentLength:
		err = errors.New("request body length differs from Content-Length")
		tail = readFailure{err}
	}
	if err != nil {
		// Preserve the terminal condition for the next inspector, even if
		// a downstream consumer has already drained the replay.
		r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(b), tail), Closer: orig, err: err}
		return nil, err
	}
	installReplay(r, b, orig)
	return b, nil
}

func installReplay(r *http.Request, wire []byte, closer io.Closer) *replayBody {
	replay := &replayBody{Reader: bytes.NewReader(wire), Closer: closer, wire: wire}
	r.Body = replay
	// Keep existing retry support in sync without making a stream retryable.
	if r.GetBody != nil {
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(wire)), nil }
	}
	return replay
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

// DecodedBody returns a read-only snapshot for policies and substitutions.
// Call GetBody for signatures, which cover the original content coding.
func DecodedBody(r *http.Request) ([]byte, error) {
	return decodedBody(r, BodyEncoding(r.Header))
}

func decodedBody(r *http.Request, coding string) ([]byte, error) {
	if coding == "" {
		return nil, ErrUnsupportedEncoding
	}
	wire, err := GetBody(r)
	if err != nil || coding == "identity" {
		return wire, err
	}
	body, ok := r.Body.(*replayBody)
	if !ok {
		return nil, io.ErrUnexpectedEOF
	}
	if body.decoded == nil {
		body.decoded, err = decodeGzip(wire)
	}
	return body.decoded, err
}

// ReplaceBody operates on decoded bytes. Keep the wire representation and
// digest fields intact until a complete, in-limit replacement is ready.
func ReplaceBody(r *http.Request, find, replacement []byte) error {
	if len(find) == 0 {
		return errors.New("missing body search value")
	}
	coding := BodyEncoding(r.Header)
	body, err := decodedBody(r, coding)
	if err != nil {
		return err
	}
	count := bytes.Count(body, find)
	if count == 0 || bytes.Equal(find, replacement) {
		return nil
	}
	if growth := int64(len(replacement) - len(find)); MaxBodySize > 0 && growth > 0 && int64(count) > (MaxBodySize-int64(len(body)))/growth {
		return ErrBodyTooLarge
	}
	updated := bytes.ReplaceAll(body, find, replacement)
	if coding == "gzip" {
		wire, err := encodeGzip(updated)
		if err != nil {
			return err
		}
		resetBody(r, wire).decoded = updated
	} else {
		resetBody(r, updated)
	}
	return nil
}

func resetBody(r *http.Request, body []byte) *replayBody {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	r.Header.Del("Content-Length")
	r.Header.Del("Content-MD5")
	r.Header.Del("Digest")
	r.Header.Del("Content-Digest")
	r.Header.Del("Repr-Digest")
	r.ContentLength = int64(len(body))
	return installReplay(r, body, http.NoBody)
}
