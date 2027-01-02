package main

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// proxyHandler handles incoming requests and proxies them according to the integration.
func proxyHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, webSocket: authplugins.WantsWebSocket(r)}
	w = rec
	integrationName := "unknown"
	preProxyRecorded := false
	defer func() {
		if !preProxyRecorded {
			// A policy rejection or failed plugin can end a request before the
			// normal handoff clears a verified credential.
			authplugins.ClearVerifiedToken(r)
			metrics.RecordPreProxyDuration(integrationName, time.Since(start))
		}
		metrics.RecordEndToEndDuration(integrationName, time.Since(start))
	}()

	cfg, valid := requestRoute(r)
	integ := cfg.integration
	if integ == nil {
		metrics.IncRequest("unknown")
		if !valid {
			rejectTarget(w, "unknown")
			return
		}
		logger.Warn("no integration configured")
		proxyError(w, "unknown", http.StatusNotFound, "integration not found", internalReasonIntegrationNotFound)
		return
	}
	integrationName = integ.Name
	metrics.IncRequest(integ.Name)

	callerID, failed := integ.authenticateCaller(r)
	if failed != nil {
		if challenge := failed.challenge(integ.Name); challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		logger.LogAttrs(r.Context(), slog.LevelWarn, "authentication failed",
			slog.String("integration", integ.Name), slog.String("remote", r.RemoteAddr))
		authError(w, integ.Name, http.StatusUnauthorized, "authentication failed", internalReasonIncomingAuthFailure)
		return
	}

	// URLs can contain credentials, including before a path replacement.
	logger.LogAttrs(r.Context(), slog.LevelInfo, "incoming request",
		slog.String("method", r.Method), slog.String("integration", integ.Name), slog.String("caller_id", callerID))

	if !integ.admit(w, r, callerID) || !cfg.authorize(w, r, callerID) {
		return
	}
	resolvedDest, err := integ.resolveRequestDestination(r)
	if err != nil {
		logger.LogAttrs(r.Context(), slog.LevelWarn, "invalid destination header",
			slog.String("integration", integ.Name), slog.Any("error", err))
		proxyError(w, integ.Name, http.StatusBadRequest, "invalid destination", internalReasonInvalidDestination)
		return
	}
	isWebSocket, status := webSocketHandshake(r, resolvedDest.Scheme)
	if status != 0 {
		rejectWebSocket(w, integ.Name, status)
		return
	}

	// Take a private request copy only once, after the route and policies
	// have accepted the request. Outgoing plugins need the verified caller.
	r = r.WithContext(metrics.WithCaller(r.Context(), callerID))
	// Keep the client-facing target on the stack until a hook needs it.
	metricsHost, metricsURI, metricsURL := r.Host, r.RequestURI, *r.URL
	applyResolvedDestination(r, resolvedDest)
	r.Header.Del(destinationHeader)
	r.Header.Del(integrationHeader)

	if plugin, err := integ.addCredentials(r); err != nil {
		status, reason := outgoingFailure(err)
		logger.LogAttrs(r.Context(), slog.LevelWarn, "outgoing auth failed",
			slog.String("integration", integ.Name), slog.String("plugin", plugin), slog.Int("status", status))
		authError(w, integ.Name, status, reason, internalReasonOutgoingAuthFailure)
		return
	}
	if len(integ.IncomingAuth) != 0 {
		authplugins.ClearVerifiedToken(r)
	}
	if integ.proxy == nil {
		proxyError(w, integ.Name, http.StatusBadGateway, "no proxy configured", internalReasonNoProxyConfigured)
		return
	}

	if metrics.HasRequestObservers() {
		// Hooks use the live request so any buffered body is restored for
		// forwarding. Give them a separate copy of the original URL.
		host, uri, target := r.Host, r.RequestURI, r.URL
		original := metricsURL
		r.Host, r.RequestURI, r.URL = metricsHost, metricsURI, &original
		metrics.OnRequest(integ.Name, r)
		r.Host, r.RequestURI, r.URL = host, uri, target
	}
	handoffStart := time.Now()
	// Update our private copy in place. ReverseProxy will clone it for the transport.
	*r = *r.WithContext(metrics.WithUpstreamRoundtripStart(r.Context(), handoffStart))
	metrics.RecordPreProxyDuration(integ.Name, handoffStart.Sub(start))
	preProxyRecorded = true
	proxy := integ.proxy
	if isWebSocket && integ.webSocketProxy != nil {
		proxy = integ.webSocketProxy
	}
	proxy.ServeHTTP(rec, r)
	logger.LogAttrs(r.Context(), slog.LevelInfo, "upstream response",
		slog.String("integration", integ.Name), slog.Int("status", rec.status))
}

// Resolve an explicit integration header only on listeners that accept
// it. An invalid target (400) differs from a valid, unknown route (404).
func requestRoute(r *http.Request) (requestConfig, bool) {
	if r.Method == http.MethodConnect || r.URL.User != nil || r.URL.Opaque != "" || !endpoint.ValidProxyPath(r.URL.Path) {
		return requestConfig{}, false
	}
	if !*disableXATInt && (*xAtIntHost == "" || strings.EqualFold(r.Host, *xAtIntHost)) {
		route := r.Header.Values(integrationHeader)
		if len(route) > 1 {
			return requestConfig{}, false
		}
		if len(route) == 1 {
			cfg := configForRequest(route[0])
			return cfg, cfg.integration != nil || endpoint.IntegrationName(route[0]) != ""
		}
	}
	host := r.Host
	if strings.Contains(host, ":") {
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
	}
	return configForRequest(host), true
}

// Rate limits run before inspecting the body. Use the authenticated
// identity when available and fall back to the direct peer for anonymous calls.
func (i *Integration) admit(w http.ResponseWriter, r *http.Request, caller string) bool {
	if i.inLimiter.limit > 0 {
		if caller == "*" {
			var err error
			caller, _, err = net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				caller = r.RemoteAddr
			}
		}
		key := integrationRateLimitKey(i.Name, caller)
		if ok, wait := i.inLimiter.allowWithRetry(key); !ok {
			logger.LogAttrs(r.Context(), slog.LevelWarn, "caller exceeded rate limit",
				slog.String("caller", caller), slog.String("integration", i.Name))
			rejectRateLimit(w, i.Name, wait, "caller rate limited", internalReasonCallerRateLimited)
			return false
		}
	}
	if ok, wait := i.outLimiter.allowWithRetry(i.Name); !ok {
		logger.LogAttrs(r.Context(), slog.LevelWarn, "integration exceeded rate limit",
			slog.String("integration", i.Name))
		rejectRateLimit(w, i.Name, wait, "integration rate limited", internalReasonIntegrationRateLimited)
		return false
	}
	return true
}

func integrationRateLimitKey(integrationName, callerKey string) string {
	return integrationName + ":" + callerKey
}

// The two policies and destination query check share one view of the
// request, including decoded query fields and the replayable body.
func (cfg requestConfig) authorize(w http.ResponseWriter, r *http.Request, caller string) bool {
	integ := cfg.integration
	if !stripConnectionHeaders(r.Header) {
		rejectTarget(w, integ.Name)
		return false
	}
	r.Header.Del("X-Tls-Client-Cn")
	// Inbound authentication may explicitly consume a trusted gateway header.
	// Policies must not treat arbitrary client forwarding claims as verified.
	stripForwardingHeaders(r.Header)
	check := requestCheck{r: r}
	if blocked, _ := check.lookup(cfg.deny, caller, r.URL.Path, r.Method, denyMode); blocked != nil {
		logger.LogAttrs(r.Context(), slog.LevelWarn, "request denied by denylist",
			slog.String("integration", integ.Name), slog.String("caller_id", caller))
		proxyError(w, integ.Name, http.StatusForbidden, "denylist matched", internalReasonDenylistMatch)
		return false
	}
	// A present, empty caller map grants no access. Only absence disables the check.
	if cfg.allow != nil {
		if granted, miss := check.lookup(cfg.allow, caller, r.URL.Path, r.Method, allowMode); granted == nil {
			detail := miss.String()
			reason, metric := "no allowlist match", internalReasonNoAllowlistMatch
			if detail != "" {
				reason, metric = "request constraints not met", internalReasonConstraintFailure
			} else {
				detail = reason
			}
			logger.LogAttrs(r.Context(), slog.LevelWarn, "request blocked",
				slog.String("integration", integ.Name), slog.String("caller_id", caller), slog.String("reason", detail))
			proxyError(w, integ.Name, http.StatusForbidden, reason, metric)
			return false
		}
	}
	if !integ.acceptsQuery(&check) {
		rejectTarget(w, integ.Name)
		return false
	}
	return true
}
