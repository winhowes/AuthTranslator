package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// statusRecorder captures the HTTP status code written by a handler.
type statusRecorder struct {
	http.ResponseWriter
	status    int
	webSocket bool
}

// ensure interfaces are forwarded when supported by the underlying writer
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		conn, rw, err := h.Hijack()
		// ReverseProxy writes 101 directly on the hijacked connection.
		if err == nil {
			r.status = http.StatusSwitchingProtocols
		}
		return conn, rw, err
	}
	return nil, nil, fmt.Errorf("hijacker not supported")
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) CloseNotify() <-chan bool {
	if cn, ok := r.ResponseWriter.(http.CloseNotifier); ok {
		return cn.CloseNotify()
	}
	return nil
}

func (r *statusRecorder) ReadFrom(src io.Reader) (int64, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if rf, ok := r.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(r.ResponseWriter, src)
}

func (r *statusRecorder) Push(target string, opts *http.PushOptions) error {
	if p, ok := r.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReverseProxy handles ordinary final headers. Apply equivalent hop-by-hop
// cleanup to informational responses, upgrades and trailers. None of these
// can carry Content-Length. Upgrades add their own fields after validation.
func stripResponseHopHeaders(h http.Header, connection []string) {
	if len(h) == 0 {
		return
	}
	for _, line := range connection {
		for name := range strings.SplitSeq(line, ",") {
			h.Del(strings.Trim(name, " \t"))
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length",
	} {
		delete(h, name)
	}
}

func (r *statusRecorder) WriteHeader(code int) {
	// ReverseProxy writes interim headers directly, before ModifyResponse.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		stripResponseHopHeaders(r.Header(), r.Header().Values("Connection"))
		stripErrorMarkers(r.Header())
	} else {
		r.status = code
		if r.webSocket && code >= http.StatusOK {
			closeFailedHandshake(r.Header(), code)
		}
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}
