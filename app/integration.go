package main

import (
	"crypto/tls"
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
	"strings"
	"sync"
	"time"

	"github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/rotation"
	"github.com/winhowes/AuthTranslator/app/internal/tlsconfig"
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
	affinityHeader      = "X-At-Affinity"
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
type upstreamTransport struct{ *tlsconfig.OriginTransport }

func (t upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.OriginTransport.RoundTrip(req)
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
	if provider, ok := cfg.(authplugins.ProviderConfig); ok {
		if err := provider.PrepareProvider(); err != nil {
			return nil, err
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
	pooled bool
}

// CallerConfig defines allowed paths and methods for a specific caller
// identifier.
type CallerConfig = integrationplugins.CallerConfig
type CallRule = integrationplugins.CallRule
type RequestConstraint = integrationplugins.RequestConstraint

// Integration represents a configured proxy integration.
type Integration struct {
	Name                string             `json:"name" yaml:"name"`
	Destination         string             `json:"destination" yaml:"destination"`
	InRateLimit         int                `json:"in_rate_limit" yaml:"in_rate_limit"`
	OutRateLimit        int                `json:"out_rate_limit" yaml:"out_rate_limit"`
	IncomingAuth        []AuthPluginConfig `json:"incoming_auth" yaml:"incoming_auth"`
	OutgoingAuth        []AuthPluginConfig `json:"outgoing_auth" yaml:"outgoing_auth"`
	CredentialSelection string             `json:"credential_selection,omitempty" yaml:"credential_selection,omitempty"`
	RateLimitWindow     string             `json:"rate_limit_window" yaml:"rate_limit_window,omitempty"`
	RateLimitStrategy   string             `json:"rate_limit_strategy,omitempty" yaml:"rate_limit_strategy,omitempty"`

	rateLimitDur time.Duration `json:"-" yaml:"-"`

	IdleConnTimeout       string `json:"idle_conn_timeout,omitempty" yaml:"idle_conn_timeout,omitempty"`
	TLSHandshakeTimeout   string `json:"tls_handshake_timeout,omitempty" yaml:"tls_handshake_timeout,omitempty"`
	ResponseHeaderTimeout string `json:"response_header_timeout,omitempty" yaml:"response_header_timeout,omitempty"`
	TLSCA                 string `json:"tls_ca,omitempty" yaml:"tls_ca,omitempty"`
	DisableKeepAlives     bool   `json:"disable_keep_alives,omitempty" yaml:"disable_keep_alives,omitempty"`
	MaxIdleConns          int    `json:"max_idle_conns,omitempty" yaml:"max_idle_conns,omitempty"`
	MaxIdleConnsPerHost   int    `json:"max_idle_conns_per_host,omitempty" yaml:"max_idle_conns_per_host,omitempty"`

	inLimiter   *RateLimiter
	outLimiter  *RateLimiter
	credentials *secrets.Pool

	destinationURL *url.URL               `json:"-" yaml:"-"`
	proxy          *httputil.ReverseProxy `json:"-" yaml:"-"`
	webSocketProxy *httputil.ReverseProxy

	destinationQuery  url.Values
	destinationFields int
	customQueryLimit  bool
	wildcardHost      hostPattern
}

var integrations = struct {
	sync.RWMutex
	m map[string]*Integration
}{m: make(map[string]*Integration)}

// prepareIntegration validates the config and populates parsed fields
// without storing it in the global map.
func prepareIntegration(i *Integration) error {
	i.Name = endpoint.IntegrationName(i.Name)
	if i.Name == "" {
		return errors.New("invalid integration name")
	}

	u, err := parseURL(i.Destination)
	if err != nil || !endpoint.ValidDestination(u) {
		return errors.New("invalid destination URL, host, port or wildcard")
	}
	i.destinationURL = u
	i.destinationQuery = u.Query()
	i.destinationFields = 0
	if u.RawQuery != "" {
		i.destinationFields = strings.Count(u.RawQuery, "&") + 1
	}
	i.customQueryLimit = strings.Contains(os.Getenv("GODEBUG"), "urlmaxqueryparams=")
	i.wildcardHost = nil
	if host := u.Hostname(); strings.Contains(host, "*") {
		i.wildcardHost = compileHostPattern(host)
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
		proxyError(w, i.Name, http.StatusBadGateway, reason, metric)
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

	var lists [][]string
	written := make(map[string]bool)
	bodySigned := false
	for idx, a := range i.OutgoingAuth {
		if a.Type == "mtls" && endpoint.TransportScheme(u.Scheme) != "https" {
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
		if target, ok := cfg.(interface{ SetRefreshStore(*rotation.Store) }); ok {
			target.SetRefreshStore(oauthRefreshStore)
		}
		if target, ok := cfg.(interface{ SetAccessStore(credentials.AccessStore) }); ok {
			target.SetAccessStore(oauthAccessStore)
		}
		i.OutgoingAuth[idx].pooled = false
		if writer, ok := cfg.(authplugins.FieldWriter); ok {
			fields := writer.OutgoingFields()
			if len(fields.CredentialRefs) > 0 {
				lists = append(lists, fields.CredentialRefs)
				i.OutgoingAuth[idx].pooled = len(fields.CredentialRefs) > 1
			}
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

	i.credentials, err = secrets.NewPool(i.Name, i.CredentialSelection, lists)
	if err != nil {
		return err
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
		roots, err := tlsconfig.Roots(i.TLSCA)
		if err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.RootCAs = roots
	}

	i.webSocketProxy = nil
	if endpoint.TransportScheme(u.Scheme) == "https" {
		i.webSocketProxy = newWebSocketProxy(i.proxy, tr)
	}
	i.proxy.Transport = upstreamTransport{tlsconfig.ForOrigin(tr)}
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
	for _, chain := range [][]AuthPluginConfig{i.IncomingAuth, i.OutgoingAuth} {
		for _, step := range chain {
			if provider, ok := step.parsed.(authplugins.ProviderConfig); ok {
				provider.CloseIdleConnections()
			}
		}
	}
	for _, p := range []*httputil.ReverseProxy{i.proxy, i.webSocketProxy} {
		if p != nil {
			if tr, ok := p.Transport.(interface{ CloseIdleConnections() }); ok {
				tr.CloseIdleConnections()
			}
		}
	}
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
	name = endpoint.IntegrationName(name)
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
	i, ok := integrations.m[endpoint.IntegrationName(name)]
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
	n := endpoint.IntegrationName(name)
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
