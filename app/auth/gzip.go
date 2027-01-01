package authplugins

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"math"
	"sync"
)

// Keep the source reader with the decoder so resetting it drops the reference
// to request bytes even if a truncated member fails partway through.
type gzipInput struct {
	source bytes.Reader
	reader gzip.Reader
}

var gzipReaders = sync.Pool{New: func() any { return new(gzipInput) }}
var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// Inspect exactly one member. Reading through EOF checks its checksum.
// Different servers disagree about whether to process trailing members.
func decodeGzip(wire []byte) ([]byte, error) {
	in := gzipReaders.Get().(*gzipInput)
	in.source.Reset(wire)
	defer func() {
		in.source.Reset(nil)
		in.reader.Header = gzip.Header{}
		gzipReaders.Put(in)
	}()
	if err := in.reader.Reset(&in.source); err != nil {
		return nil, err
	}
	defer in.reader.Close()
	in.reader.Multistream(false)
	var reader io.Reader = &in.reader
	if MaxBodySize > 0 && MaxBodySize < math.MaxInt64 {
		reader = io.LimitReader(reader, MaxBodySize+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if MaxBodySize > 0 && int64(len(data)) > MaxBodySize {
		return nil, ErrBodyTooLarge
	}
	if in.source.Len() != 0 {
		return nil, errors.New("trailing data after gzip member")
	}
	return data, nil
}

// Even an in-limit replacement can grow on the wire after compression.
type gzipOutput struct{ bytes.Buffer }

func (out *gzipOutput) Write(p []byte) (int, error) {
	if MaxBodySize > 0 && int64(len(p)) > MaxBodySize-int64(out.Len()) {
		return 0, ErrBodyTooLarge
	}
	return out.Buffer.Write(p)
}

func encodeGzip(plain []byte) ([]byte, error) {
	var dst gzipOutput
	z := gzipWriters.Get().(*gzip.Writer)
	z.Reset(&dst)
	_, err := z.Write(plain)
	if err == nil {
		err = z.Close()
	}
	z.Reset(io.Discard)
	gzipWriters.Put(z)
	return dst.Bytes(), err
}
