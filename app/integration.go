package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

var parseURL = url.Parse

var errWebSocketResponse = errors.New("invalid WebSocket response")

// ReverseProxy can log raw errors while copying an upstream body after
// response headers have been sent. Keep the signal without exposing URLs
// or upstream data via the process-wide logger.
type proxyErrorLog string

func (integration proxyErrorLog) Write(message []byte) (int, error) {
	logger.Warn("upstream proxy error", "integration", string(integration))
	return len(message), nil
}

// ReverseProxy otherwise allocates a fresh 32 KiB copy buffer per response.
const proxyBufferSize = 32 << 10

type proxyBufferPool struct{ sync.Pool }

var responseBuffers = &proxyBufferPool{sync.Pool{New: func() any { return new([proxyBufferSize]byte) }}}

func (p *proxyBufferPool) Get() []byte  { return p.Pool.Get().(*[proxyBufferSize]byte)[:] }
func (p *proxyBufferPool) Put(b []byte) { p.Pool.Put((*[proxyBufferSize]byte)(b)) }

// Use net/http's canonical spelling so the per-request lookups, writes
// and removals don't allocate copies of these names.
const (
	integrationHeader   = "X-At-Int"
	destinationHeader   = "X-At-Destination"
	upstreamErrorHeader = "X-At-Upstream-Error"
	errorReasonHeader   = "X-At-Error-Reason"
)

// AuthTranslator owns these fields, including on informational responses.
func stripErrorMarkers(h http.Header) {
	h.Del(errorReasonHeader)
	h.Del(upstreamErrorHeader)
}

// Capture Connection options before ReverseProxy removes them. They apply
// to trailers too, including fields that arrive only after reading the body.
// Embedding the transport keeps its idle-connection cleanup on reload.
type upstreamTransport struct{ *http.Transport }

func (t upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.Transport.RoundTrip(req)
	if err == nil && resp.StatusCode != http.StatusSwitchingProtocols &&
		(resp.Trailer != nil || len(resp.TransferEncoding) > 0 || resp.ProtoMajor >= 2) {
		body := &upstreamTrailerBody{ReadCloser: resp.Body, response: resp, connection: resp.Header.Values("Connection")}
		body.stripTrailers()
		resp.Body = body
	}
	return resp, err
}

type upstreamTrailerBody struct {
	io.ReadCloser
	response   *http.Response
	connection []string
}

func (b *upstreamTrailerBody) stripTrailers() {
	stripResponseHopHeaders(b.response.Trailer, b.connection)
	stripErrorMarkers(b.response.Trailer)
}

// ReverseProxy closes the body before forwarding trailers. At that point
// the transport has populated both announced and late trailer fields.
func (b *upstreamTrailerBody) Close() error {
	err := b.ReadCloser.Close()
	b.stripTrailers()
	return err
}

// paramRules is the interface every auth-plugin already satisfies.
type paramRules interface {
	RequiredParams() []string
	OptionalParams() []string
}

type secretRefsProvider interface {
	SecretRefs() []string
}

// Incoming and outgoing plugins share one configuration contract.
type authConfigParser interface {
	paramRules
	ParseParams(map[string]any) (any, error)
}

func parseAuthConfig(p authConfigParser, params map[string]any) (any, error) {
	cfg, err := p.ParseParams(params)
	if err != nil {
		return nil, err
	}
	if err := validateRequired(cfg, p); err != nil {
		return nil, err
	}
	for _, ref := range collectSecretRefs(cfg) {
		if err := secrets.ValidateSecret(ref); err != nil {
			return nil, fmt.Errorf("%w. Use a secret reference such as env:NAME", err)
		}
	}
	return cfg, nil
}

// validateRequired checks that all fields named in rules.RequiredParams()
// are non-zero in v.  It assumes v has already been produced by the plugin’s
// ParseParams, which should take care of “unknown field” errors by calling
// json.Decoder.DisallowUnknownFields internally.
func validateRequired(v interface{}, rules paramRules) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return fmt.Errorf("validateRequired: expected struct, got %T", v)
	}

	// Build map jsonTag → fieldValue for zero-check lookup.
	fields := make(map[string]reflect.Value)
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		sf := rt.Field(i)

		// Determine the JSON key name for the field. Tags may omit the
		// name like `json:",omitempty"` which means use the field name.
		jsonTag := sf.Tag.Get("json")
		name := sf.Name
		if jsonTag != "" {
			if jsonTag == "-" {
				continue
			}
			if comma := strings.Index(jsonTag, ","); comma >= 0 {
				if comma > 0 {
					name = jsonTag[:comma]
				}
				// comma == 0 means default field name
			} else {
				name = jsonTag
			}
		}

		fields[name] = rv.Field(i)
	}

	// All required params must be present and non-zero.
	for _, req := range rules.RequiredParams() {
		fv, ok := fields[req]
		if !ok {
			return fmt.Errorf("required param %q not found in struct", req)
		}
		if fv.IsZero() {
			return fmt.Errorf("missing param %q", req)
		}
	}

	return nil
}

// collectSecretRefs returns plugin-declared secret refs plus any fields named
// "secrets" (case-insensitive) that are slices of strings. It assumes cfg is a
// struct or pointer to struct for reflective collection.
func collectSecretRefs(cfg interface{}) []string {
	var refs []string
	if p, ok := cfg.(secretRefsProvider); ok {
		refs = append(refs, p.SecretRefs()...)
	}

	rv := reflect.ValueOf(cfg)
	if rv.Kind() == reflect.Pointer {
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return refs
	}
	rt := rv.Type()
	for i := 0; i < rt.NumField(); i++ {
		sf := rt.Field(i)
		name := sf.Tag.Get("json")
		if comma := strings.Index(name, ","); comma >= 0 {
			name = name[:comma]
		}
		if name == "" {
			name = sf.Name
		}
		if strings.EqualFold(name, "secrets") && sf.Type.Kind() == reflect.Slice && sf.Type.Elem().Kind() == reflect.String {
			slice := rv.Field(i)
			for j := 0; j < slice.Len(); j++ {
				refs = append(refs, slice.Index(j).String())
			}
		}
	}
	return refs
}

// AuthPluginConfig ties an auth plugin type to its parameters. The Params field
// holds the raw configuration from the YAML config while parsed is used at
// runtime after being validated by the plugin's ParseParams function.
type AuthPluginConfig struct {
	Type   string                 `json:"type" yaml:"type"`
	Params map[string]interface{} `json:"params" yaml:"params"`

	parsed interface{}
}

// CallerConfig defines allowed paths and methods for a specific caller
// identifier.
type CallerConfig = integrationplugins.CallerConfig
type CallRule = integrationplugins.CallRule
type RequestConstraint = integrationplugins.RequestConstraint

// Integration represents a configured proxy integration.
type Integration struct {
	Name              string             `json:"name" yaml:"name"`
	Destination       string             `json:"destination" yaml:"destination"`
	InRateLimit       int                `json:"in_rate_limit" yaml:"in_rate_limit"`
	OutRateLimit      int                `json:"out_rate_limit" yaml:"out_rate_limit"`
	IncomingAuth      []AuthPluginConfig `json:"incoming_auth" yaml:"incoming_auth"`
	OutgoingAuth      []AuthPluginConfig `json:"outgoing_auth" yaml:"outgoing_auth"`
	RateLimitWindow   string             `json:"rate_limit_window" yaml:"rate_limit_window,omitempty"`
	RateLimitStrategy string             `json:"rate_limit_strategy,omitempty" yaml:"rate_limit_strategy,omitempty"`

	rateLimitDur time.Duration `json:"-" yaml:"-"`

	IdleConnTimeout       string `json:"idle_conn_timeout,omitempty" yaml:"idle_conn_timeout,omitempty"`
	TLSHandshakeTimeout   string `json:"tls_handshake_timeout,omitempty" yaml:"tls_handshake_timeout,omitempty"`
	ResponseHeaderTimeout string `json:"response_header_timeout,omitempty" yaml:"response_header_timeout,omitempty"`
	TLSCA                 string `json:"tls_ca,omitempty" yaml:"tls_ca,omitempty"`
	DisableKeepAlives     bool   `json:"disable_keep_alives,omitempty" yaml:"disable_keep_alives,omitempty"`
	MaxIdleConns          int    `json:"max_idle_conns,omitempty" yaml:"max_idle_conns,omitempty"`
	MaxIdleConnsPerHost   int    `json:"max_idle_conns_per_host,omitempty" yaml:"max_idle_conns_per_host,omitempty"`

	inLimiter  *RateLimiter
	outLimiter *RateLimiter

	destinationURL *url.URL               `json:"-" yaml:"-"`
	proxy          *httputil.ReverseProxy `json:"-" yaml:"-"`
	webSocketProxy *httputil.ReverseProxy

	destinationQuery          url.Values
	destinationFields         int
	customQueryLimit          bool
	requiresDestinationHeader bool
	wildcardHostPattern       string
}

var integrations = struct {
	sync.RWMutex
	m map[string]*Integration
}{m: make(map[string]*Integration)}

var nameRegexp = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// prepareIntegration validates the config and populates parsed fields
// without storing it in the global map.
func prepareIntegration(i *Integration) error {
	i.Name = strings.ToLower(i.Name)
	if !nameRegexp.MatchString(i.Name) {
		return errors.New("invalid integration name")
	}

	u, err := parseURL(i.Destination)
	if err != nil || !validDestination(u) {
		return errors.New("invalid destination URL, host, port or wildcard")
	}
	i.destinationURL = u
	i.destinationQuery = u.Query()
	i.destinationFields = 0
	if u.RawQuery != "" {
		i.destinationFields = strings.Count(u.RawQuery, "&") + 1
	}
	i.customQueryLimit = strings.Contains(os.Getenv("GODEBUG"), "urlmaxqueryparams=")
	i.requiresDestinationHeader = strings.Contains(u.Hostname(), "*")
	i.wildcardHostPattern = ""
	if i.requiresDestinationHeader {
		i.wildcardHostPattern = strings.ToLower(u.Hostname())
	}
	// proxyHandler resolves the destination exactly once, before signing.
	// Rewrite runs after net/http has removed hop-by-hop and forwarding headers.
	i.proxy = &httputil.ReverseProxy{
		Rewrite:    rewriteProxyRequest,
		BufferPool: responseBuffers,
		ErrorLog:   log.New(proxyErrorLog(i.Name), "", 0),
	}
	i.proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		// Transport errors can include signed URLs, tokens and internal hosts.
		reason, metric := "upstream request failed", "upstream_request_failed"
		if errors.Is(err, errWebSocketResponse) {
			reason, metric = "invalid websocket response", "invalid_websocket_response"
		}
		logger.Warn(reason, "integration", i.Name)
		metrics.IncInternalResponse(i.Name, http.StatusBadGateway, metric)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, reason)
		http.Error(w, "Bad Gateway: "+reason, http.StatusBadGateway)
	}
	i.proxy.ModifyResponse = func(resp *http.Response) error {
		start := time.Now()
		if t, ok := metrics.UpstreamRoundtripStart(resp.Request.Context()); ok {
			metrics.RecordUpstreamRoundtripDuration(i.Name, time.Since(t))
		}
		if resp.StatusCode == http.StatusSwitchingProtocols && !prepareWebSocketResponse(resp) {
			return errWebSocketResponse
		}
		stripErrorMarkers(resp.Header)
		if resp.StatusCode == http.StatusUnauthorized {
			for _, cfg := range i.OutgoingAuth {
				if p, ok := authplugins.GetOutgoing(cfg.Type).(authplugins.CredentialInvalidator); ok {
					p.Invalidate(resp.Request, cfg.parsed)
				}
			}
		}
		caller := metrics.Caller(resp.Request.Context())
		metrics.OnResponse(i.Name, caller, resp.Request, resp)
		if resp.StatusCode != http.StatusSwitchingProtocols && (resp.StatusCode < http.StatusOK || resp.StatusCode >= 300) {
			resp.Header.Set(upstreamErrorHeader, "true")
		}
		metrics.RecordResponseProcessingDuration(i.Name, time.Since(start))
		return nil
	}

	if i.RateLimitWindow != "" {
		d, err := time.ParseDuration(i.RateLimitWindow)
		if err != nil {
			return fmt.Errorf("invalid rate_limit_window: %w", err)
		}
		if d <= 0 {
			return fmt.Errorf("rate_limit_window must be > 0")
		}
		i.rateLimitDur = d
	} else {
		i.rateLimitDur = 0
	}

	if i.RateLimitStrategy == "" {
		i.RateLimitStrategy = "fixed_window"
	}
	switch i.RateLimitStrategy {
	case "fixed_window", "token_bucket", "leaky_bucket":
	default:
		return fmt.Errorf("invalid rate_limit_strategy %s", i.RateLimitStrategy)
	}

	for idx, a := range i.IncomingAuth {
		p := authplugins.GetIncoming(a.Type)
		if p == nil {
			return fmt.Errorf("incoming_auth[%d] unknown incoming auth type %q", idx, a.Type)
		}
		cfg, err := parseAuthConfig(p, a.Params)
		if err != nil {
			return fmt.Errorf("incoming_auth[%d] (%s): %w", idx, a.Type, err)
		}
		i.IncomingAuth[idx].parsed = cfg
	}

	written := make(map[string]bool)
	bodySigned := false
	for idx, a := range i.OutgoingAuth {
		if a.Type == "mtls" && transportScheme(u.Scheme) != "https" {
			return errors.New("outgoing mtls requires HTTPS or WSS with server verification")
		}
		p := authplugins.GetOutgoing(a.Type)
		if p == nil {
			return fmt.Errorf("outgoing_auth[%d] unknown outgoing auth type %q", idx, a.Type)
		}
		cfg, err := parseAuthConfig(p, a.Params)
		if err != nil {
			return fmt.Errorf("outgoing_auth[%d] (%s): %w", idx, a.Type, err)
		}
		if writer, ok := cfg.(authplugins.FieldWriter); ok {
			fields := writer.OutgoingFields()
			for _, name := range fields.Headers {
				header := http.CanonicalHeaderKey(name)
				if !authplugins.ValidOutgoingHeader(header) {
					return fmt.Errorf("invalid or reserved outgoing header for %s", a.Type)
				}
				if written[header] {
					return fmt.Errorf("multiple outgoing plugins write %s", header)
				}
				written[header] = true
			}
			if bodySigned && fields.ChangesBody {
				return errors.New("body replacements must run before outgoing body signatures")
			}
			bodySigned = bodySigned || fields.SignsBody
		}
		i.OutgoingAuth[idx].parsed = cfg

		if tp, ok := p.(interface {
			Transport(interface{}) *http.Transport
		}); ok {
			if t := tp.Transport(cfg); t != nil {
				if i.proxy.Transport != nil {
					return errors.New("multiple outgoing transports configured")
				}
				i.proxy.Transport = t
			}
		}
	}

	base := i.proxy.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	transport, ok := base.(*http.Transport)
	if !ok || transport == nil {
		return errors.New("integration requires an HTTP transport")
	}
	tr := transport.Clone()
	if err := i.applyTransportSettings(tr, u.Scheme); err != nil {
		return err
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		return errors.New("upstream TLS requires server certificate verification")
	}
	if i.TLSCA != "" {
		// A replacement must read its own trust bundle, even when a request
		// still uses a cached value from the previous configuration.
		bundle, err := secrets.LoadFresh(context.Background(), i.TLSCA)
		if err != nil {
			return errors.New("cannot load upstream tls_ca")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(bundle)) {
			return errors.New("upstream tls_ca requires a PEM certificate bundle")
		}
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.RootCAs = roots
	}

	i.proxy.Transport = upstreamTransport{tr}
	i.webSocketProxy = nil
	if transportScheme(u.Scheme) == "https" {
		i.webSocketProxy = newWebSocketProxy(i.proxy, tr)
	}
	return nil
}

// setLimiters is called at publication, after the entire replacement has
// passed validation. In-flight and new requests share unchanged budgets.
func (i *Integration) setLimiters(old *Integration) {
	window := i.rateLimitDur
	if window == 0 {
		window = time.Minute
	}
	var in, out *RateLimiter
	if old != nil {
		in, out = old.inLimiter, old.outLimiter
	}
	i.inLimiter = in.reuseOrNew(i.InRateLimit, window, i.RateLimitStrategy)
	i.outLimiter = out.reuseOrNew(i.OutRateLimit, window, i.RateLimitStrategy)
}

// stop releases idle resources without interrupting in-flight tunnels.
func (i *Integration) stop() { i.stopReplaced(nil) }

func (i *Integration) stopReplaced(next *Integration) {
	if i.inLimiter != nil && (next == nil || i.inLimiter != next.inLimiter) {
		i.inLimiter.Stop()
	}
	if i.outLimiter != nil && (next == nil || i.outLimiter != next.outLimiter) {
		i.outLimiter.Stop()
	}
	for _, p := range []*httputil.ReverseProxy{i.proxy, i.webSocketProxy} {
		if p != nil {
			if tr, ok := p.Transport.(interface{ CloseIdleConnections() }); ok {
				tr.CloseIdleConnections()
			}
		}
	}
}

func (i *Integration) resolveRequestDestination(r *http.Request) (*url.URL, error) {
	if !i.requiresDestinationHeader {
		return i.destinationURL, nil
	}

	headers := r.Header.Values(destinationHeader)
	if len(headers) != 1 || headers[0] == "" {
		return nil, errors.New("expected one X-AT-Destination header")
	}
	header := headers[0]

	dest, err := url.Parse(header)
	if err != nil || dest.User != nil || dest.Opaque != "" || (dest.EscapedPath() != "" && dest.EscapedPath() != "/") ||
		strings.ContainsAny(header, "?#") || !endpoint.ValidAuthority(dest, dest.Hostname()) {
		return nil, errors.New("invalid X-AT-Destination origin")
	}
	scheme := dest.Scheme
	if scheme == "" {
		scheme = i.destinationURL.Scheme
	}
	if !strings.EqualFold(scheme, i.destinationURL.Scheme) {
		return nil, errors.New("invalid X-AT-Destination header: unexpected scheme")
	}

	if !matchWildcardHost(i.wildcardHostPattern, dest.Hostname()) {
		return nil, errors.New("invalid X-AT-Destination header: host not permitted")
	}

	port := dest.Port()
	cfgPort := i.destinationURL.Port()
	switch {
	case cfgPort != "" && port == "":
		dest.Host = net.JoinHostPort(dest.Hostname(), cfgPort)
	case cfgPort != "" && port != cfgPort:
		return nil, errors.New("invalid X-AT-Destination header: unexpected port")
	case cfgPort == "" && port != "":
		return nil, errors.New("invalid X-AT-Destination header: unexpected port")
	}

	resolved := *i.destinationURL
	resolved.Scheme = scheme
	resolved.Host = dest.Host
	resolved.User = nil
	return &resolved, nil
}

// Reject malformed queries before credentials are added. Validate the
// combined field count, including empty fields, before the reverse proxy
// could silently replace an over-limit query with an empty string.
func (i *Integration) acceptsQuery(check *requestCheck) bool {
	raw := check.r.URL.RawQuery
	if raw == "" {
		return true
	}
	if i.customQueryLimit {
		// Delegate custom limits to Go, including explicitly raised limits.
		if i.destinationFields == 0 {
			return check.parseQuery() == nil
		}
		if _, err := url.ParseQuery(i.destinationURL.RawQuery + "&" + raw); err != nil {
			return false
		}
	} else if strings.Count(raw, "&")+1+i.destinationFields > 10_000 {
		return false
	}

	if check.query != nil {
		// Reuse the policy decoder, including a previous failed parse.
		if check.queryErr != nil {
			return false
		}
		for key := range i.destinationQuery {
			if check.query.Has(key) {
				return false
			}
		}
		return true
	}

	// No policy needed the values. Validate syntax in place and only
	// unescape names if the destination has fixed keys to protect.
	if !validQueryEncoding(raw) {
		return false
	}
	if len(i.destinationQuery) > 0 {
		for field := range strings.SplitSeq(raw, "&") {
			if field == "" {
				continue
			}
			name, _, _ := strings.Cut(field, "=")
			key, _ := url.QueryUnescape(name) // escapes checked above
			if i.destinationQuery.Has(key) {
				return false
			}
		}
	}
	return true
}

func validQueryEncoding(raw string) bool {
	if strings.IndexByte(raw, ';') >= 0 {
		return false
	}
	for {
		i := strings.IndexByte(raw, '%')
		if i < 0 {
			return true
		}
		if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
			return false
		}
		raw = raw[i+3:]
	}
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'F' || 'a' <= c && c <= 'f'
}

func stripForwardingHeaders(h http.Header) {
	h.Del("Forwarded")
	h.Del("X-Real-Ip")
	for key := range h {
		if strings.HasPrefix(key, "X-Forwarded-") {
			delete(h, key)
		}
	}
}

func rewriteProxyRequest(pr *httputil.ProxyRequest) {
	// With a custom urlmaxqueryparams Go re-encodes even valid queries.
	// Preserve order, bare keys and exact escaping for signed URLs. If a
	// plugin changed the query, never restore input that Go cannot parse.
	if raw := pr.In.URL.RawQuery; raw != pr.Out.URL.RawQuery {
		if _, err := url.ParseQuery(raw); err == nil {
			pr.Out.URL.RawQuery = raw
		}
	}
	// Trust only the direct peer. Do not delegate client-supplied forwarding
	// assertions (including custom X-Forwarded-* fields) to the upstream.
	stripForwardingHeaders(pr.Out.Header)
	// Trailer fields arrive after header authentication and policy checks.
	// Keep them off the outgoing request, including after buffered reads.
	pr.Out.Trailer = nil
	if ip, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
		pr.Out.Header.Set("X-Forwarded-For", ip)
	}
}

func validDestination(u *url.URL) bool {
	scheme := transportScheme(u.Scheme)
	if scheme != "http" && scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		strings.Contains(u.Path, "*") || strings.Contains(u.RawQuery, "*") || !validProxyPath(u.Path) {
		return false
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return false
	}
	host := u.Hostname()
	if last := strings.LastIndexByte(host, '*'); last >= 0 {
		// Every wildcard must be scoped below a fixed registrable domain.
		// A bare wildcard or an arbitrary suffix cannot pin the credential recipient.
		base, ok := strings.CutPrefix(host[last+1:], ".")
		if !ok {
			return false
		}
		if _, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(base)); err != nil {
			return false
		}
		host = strings.ReplaceAll(host, "*", "a")
	}
	return endpoint.ValidAuthority(u, host)
}

func validProxyPath(path string) bool {
	if strings.Contains(path, "\\") || strings.IndexFunc(path, unicode.IsControl) >= 0 {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func applyResolvedDestination(req *http.Request, dest *url.URL) {
	path, rawPath := joinProxyPath(dest, req)
	targetQuery := dest.RawQuery

	req.URL.Scheme = transportScheme(dest.Scheme)
	req.URL.Host = dest.Host
	req.Host = dest.Host
	req.URL.Path = path
	req.URL.RawPath = rawPath

	if targetQuery == "" || req.URL.RawQuery == "" {
		req.URL.RawQuery = targetQuery + req.URL.RawQuery
	} else {
		req.URL.RawQuery = targetQuery + "&" + req.URL.RawQuery
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", "")
	}

}

func matchWildcardHost(pattern, host string) bool {
	if pattern == "" {
		return strings.EqualFold(pattern, host)
	}
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(host)
	if !strings.Contains(pattern, "*") {
		return host == pattern
	}

	segments := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, segments[0]) {
		return false
	}
	host = host[len(segments[0]):]
	for i := 1; i < len(segments); i++ {
		segment := segments[i]
		last := i == len(segments)-1
		if last {
			if segment == "" {
				return true
			}
			if !strings.HasSuffix(host, segment) {
				return false
			}
			if strings.HasPrefix(pattern, "*") && len(host) == len(segment) {
				return false
			}
			break
		}
		pos := strings.Index(host, segment)
		if pos < 0 {
			return false
		}
		host = host[pos+len(segment):]
	}
	return true
}

func joinProxyPath(target *url.URL, req *http.Request) (string, string) {
	if target.RawPath == "" && req.URL.RawPath == "" {
		return singleJoiningSlash(target.Path, req.URL.Path), ""
	}

	tgtEscaped := target.EscapedPath()
	reqEscaped := req.URL.EscapedPath()

	tgtHasSlash := strings.HasSuffix(tgtEscaped, "/")
	reqHasSlash := strings.HasPrefix(reqEscaped, "/")

	switch {
	case tgtHasSlash && reqHasSlash:
		return target.Path + req.URL.Path[1:], tgtEscaped + reqEscaped[1:]
	case !tgtHasSlash && !reqHasSlash:
		return target.Path + "/" + req.URL.Path, tgtEscaped + "/" + reqEscaped
	default:
		return target.Path + req.URL.Path, tgtEscaped + reqEscaped
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if a == "" || b == "" {
			return a + b
		}
		return a + "/" + b
	}
	return a + b
}

// AddIntegration validates and stores a new integration.
func AddIntegration(i *Integration) error {
	if err := prepareIntegration(i); err != nil {
		return err
	}
	integrations.Lock()
	if _, exists := integrations.m[i.Name]; exists {
		integrations.Unlock()
		return fmt.Errorf("integration %s already exists", i.Name)
	}
	i.setLimiters(nil)
	integrations.m[i.Name] = i
	integrations.Unlock()

	return nil
}

// requestConfig captures one generation of routing and authorization state.
// Writers replace whole caller maps. No locks are held during authentication,
// body reads, or the lifetime of a WebSocket connection.
type requestConfig struct {
	integration *Integration
	allow       map[string]CallerConfig
	deny        map[string][]CallRule
}

func configForRequest(name string) requestConfig {
	name = strings.ToLower(name)
	integrations.RLock()
	defer integrations.RUnlock()
	cfg := requestConfig{integration: integrations.m[name]}
	if cfg.integration != nil {
		allowlists.RLock()
		cfg.allow = allowlists.m[name]
		allowlists.RUnlock()
		denylists.RLock()
		cfg.deny = denylists.m[name]
		denylists.RUnlock()
	}
	return cfg
}

// GetIntegration retrieves an integration by name.
func GetIntegration(name string) (*Integration, bool) {
	integrations.RLock()
	i, ok := integrations.m[strings.ToLower(name)]
	integrations.RUnlock()
	return i, ok
}

// ListIntegrations returns all current integrations.
func ListIntegrations() []*Integration {
	integrations.RLock()
	defer integrations.RUnlock()
	res := make([]*Integration, 0, len(integrations.m))
	for _, i := range integrations.m {
		res = append(res, i)
	}
	return res
}

// UpdateIntegration replaces an existing integration or adds it if missing.
func UpdateIntegration(i *Integration) error {
	if err := prepareIntegration(i); err != nil {
		return err
	}
	integrations.Lock()
	old := integrations.m[i.Name]
	i.setLimiters(old)
	integrations.m[i.Name] = i
	integrations.Unlock()
	if old != nil {
		old.stopReplaced(i)
	}
	return nil
}

// DeleteIntegration removes an integration by name.
func DeleteIntegration(name string) {
	n := strings.ToLower(name)
	integrations.Lock()
	if old, ok := integrations.m[n]; ok {
		old.stop()
		delete(integrations.m, n)
	}
	allowlists.Lock()
	delete(allowlists.m, n)
	allowlists.Unlock()

	denylists.Lock()
	delete(denylists.m, n)
	denylists.Unlock()
	integrations.Unlock()
}
