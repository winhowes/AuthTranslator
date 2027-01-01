package main

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

const (
	internalReasonIntegrationNotFound    = "integration_not_found"
	internalReasonIncomingAuthFailure    = "incoming_auth_failure"
	internalReasonCallerRateLimited      = "caller_rate_limited"
	internalReasonIntegrationRateLimited = "integration_rate_limited"
	internalReasonDenylistMatch          = "denylist_match"
	internalReasonNoAllowlistMatch       = "no_allowlist_match"
	internalReasonConstraintFailure      = "constraint_failure"
	internalReasonInvalidDestination     = "invalid_destination"
	internalReasonInvalidRoute           = "invalid_request_target"
	internalReasonInvalidUpgrade         = "invalid_websocket_upgrade"
	internalReasonWebSocketUnavailable   = "websocket_unavailable"
	internalReasonOutgoingAuthFailure    = "outgoing_auth_failure"
	internalReasonNoProxyConfigured      = "no_proxy_configured"
)

func rejectTarget(w http.ResponseWriter, integration string) {
	metrics.IncInternalResponse(integration, http.StatusBadRequest, internalReasonInvalidRoute)
	w.Header().Set(upstreamErrorHeader, "false")
	w.Header().Set(errorReasonHeader, "invalid request target")
	http.Error(w, "Bad Request: invalid request target", http.StatusBadRequest)
}

func rejectWebSocket(w http.ResponseWriter, integration string, status int) {
	reason, metric := "invalid websocket upgrade", internalReasonInvalidUpgrade
	switch status {
	case http.StatusUpgradeRequired:
		reason = "websocket upgrade required"
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Sec-Websocket-Version", "13")
	case http.StatusNotImplemented:
		reason, metric = "websocket handshake unavailable", internalReasonWebSocketUnavailable
	}
	metrics.IncInternalResponse(integration, status, metric)
	w.Header().Set(upstreamErrorHeader, "false")
	w.Header().Set(errorReasonHeader, reason)
	http.Error(w, http.StatusText(status)+": "+reason, status)
}

// proxyHandler handles incoming requests and proxies them according to the integration.
func proxyHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, webSocket: wantsWebSocket(r)}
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

	host := r.Host
	if strings.Contains(host, ":") {
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
	}
	route := r.Header.Values(integrationHeader)
	useRoute := !*disableXATInt && (*xAtIntHost == "" || strings.EqualFold(r.Host, *xAtIntHost)) && len(route) > 0
	if useRoute && len(route) != 1 ||
		r.Method == http.MethodConnect || r.URL.User != nil || r.URL.Opaque != "" || !endpoint.ValidProxyPath(r.URL.Path) {
		metrics.IncRequest("unknown")
		rejectTarget(w, "unknown")
		return
	}
	if useRoute {
		host = route[0]
	}
	cfg := configForRequest(host)
	integ := cfg.integration
	if integ == nil {
		if useRoute && endpoint.IntegrationName(host) == "" {
			metrics.IncRequest("unknown")
			rejectTarget(w, "unknown")
			return
		}
		logger.Warn("no integration configured")
		metrics.IncRequest("unknown")
		metrics.IncInternalResponse("unknown", http.StatusNotFound, internalReasonIntegrationNotFound)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "integration not found")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("integration for host %s not found", host), http.StatusNotFound)
		return
	}
	integrationName = integ.Name
	metrics.IncRequest(integ.Name)

	callerID, failed := integ.authenticateCaller(r)
	if failed != nil {
		if challenge := failed.challenge(integ.Name); challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		logger.Warn("authentication failed", "integration", integ.Name, "remote", r.RemoteAddr)
		authError(w, integ.Name, http.StatusUnauthorized, "authentication failed", internalReasonIncomingAuthFailure)
		return
	}

	// URLs can contain credentials, including before a path replacement.
	logger.Info("incoming request", "method", r.Method, "integration", integ.Name, "caller_id", callerID)

	r = r.WithContext(metrics.WithCaller(r.Context(), callerID))
	var limiterKey string
	rateKey := callerID
	if integ.inLimiter.limit > 0 {
		if rateKey == "*" {
			var err error
			rateKey, _, err = net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				rateKey = r.RemoteAddr
			}
		}
		limiterKey = integrationRateLimitKey(integ.Name, rateKey)
	}

	if ok, d := integ.inLimiter.allowWithRetry(limiterKey); !ok {
		logger.Warn("caller exceeded rate limit", "caller", rateKey, "integration", integ.Name)
		metrics.IncRateLimit(integ.Name)
		metrics.IncInternalResponse(integ.Name, http.StatusTooManyRequests, internalReasonCallerRateLimited)
		if d > 0 {
			w.Header().Set("Retry-After", retrySeconds(d))
		}
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "caller rate limited")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Too Many Requests: caller %s exceeded rate limit", rateKey), http.StatusTooManyRequests)
		return
	}
	if ok, d := integ.outLimiter.allowWithRetry(integ.Name); !ok {
		logger.Warn("integration exceeded rate limit", "integration", integ.Name)
		metrics.IncRateLimit(integ.Name)
		metrics.IncInternalResponse(integ.Name, http.StatusTooManyRequests, internalReasonIntegrationRateLimited)
		if d > 0 {
			w.Header().Set("Retry-After", retrySeconds(d))
		}
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "integration rate limited")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Too Many Requests: host %s exceeded rate limit", host), http.StatusTooManyRequests)
		return
	}

	if !stripConnectionHeaders(r.Header) {
		rejectTarget(w, integ.Name)
		return
	}
	r.Header.Del("X-Tls-Client-Cn")
	// Inbound authentication may explicitly consume a trusted gateway header.
	// Policies must not treat arbitrary client forwarding claims as verified.
	stripForwardingHeaders(r.Header)
	check := requestCheck{r: r}
	if blocked, _ := check.denied(cfg.deny, callerID); blocked {
		logger.Warn("request denied by denylist", "integration", integ.Name, "caller_id", callerID)
		metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonDenylistMatch)
		w.Header().Set(errorReasonHeader, "denylist matched")
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "Forbidden: denylist matched", http.StatusForbidden)
		return
	}

	// A present, empty caller map grants no access. Only absence disables the check.
	if cfg.allow != nil {
		_, ok, reason := check.allowed(integ.Name, cfg.allow, callerID, r.URL.Path, r.Method)
		if !ok {
			if reason == "" {
				reason = "no allowlist match"
				logger.Warn("request blocked", "integration", integ.Name, "caller_id", callerID, "reason", reason)
				metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonNoAllowlistMatch)
			} else {
				logger.Warn("request failed constraints", "integration", integ.Name, "caller_id", callerID, "reason", reason)
				metrics.IncInternalResponse(integ.Name, http.StatusForbidden, internalReasonConstraintFailure)
				reason = "request constraints not met"
			}
			w.Header().Set(errorReasonHeader, reason)
			w.Header().Set(upstreamErrorHeader, "false")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, fmt.Sprintf("Forbidden: %s", reason), http.StatusForbidden)
			return
		}
	}

	if !integ.acceptsQuery(&check) {
		rejectTarget(w, integ.Name)
		return
	}
	resolvedDest, err := integ.resolveRequestDestination(r)
	if err != nil {
		logger.Warn("invalid destination header", "integration", integ.Name, "error", err)
		metrics.IncInternalResponse(integ.Name, http.StatusBadRequest, internalReasonInvalidDestination)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "invalid destination")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "Bad Request: invalid destination", http.StatusBadRequest)
		return
	}
	isWebSocket, status := webSocketHandshake(r, resolvedDest.Scheme)
	if status != 0 {
		rejectWebSocket(w, integ.Name, status)
		return
	}
	// Keep the client-facing target on the stack until a hook needs it.
	metricsHost, metricsURI, metricsURL := r.Host, r.RequestURI, *r.URL
	applyResolvedDestination(r, resolvedDest)
	r.Header.Del(destinationHeader)
	r.Header.Del(integrationHeader)

	if plugin, err := integ.addCredentials(r); err != nil {
		status, reason := outgoingFailure(err)
		logger.Warn("outgoing auth failed", "integration", integ.Name, "plugin", plugin, "status", status)
		authError(w, integ.Name, status, reason, internalReasonOutgoingAuthFailure)
		return
	}
	if len(integ.IncomingAuth) != 0 {
		authplugins.ClearVerifiedToken(r)
	}
	if integ.proxy == nil {
		metrics.IncInternalResponse(integ.Name, http.StatusBadGateway, internalReasonNoProxyConfigured)
		w.Header().Set(upstreamErrorHeader, "false")
		w.Header().Set(errorReasonHeader, "no proxy configured")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, fmt.Sprintf("Bad Gateway: no proxy configured for integration %s", integ.Name), http.StatusBadGateway)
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
	r = r.WithContext(metrics.WithUpstreamRoundtripStart(r.Context(), handoffStart))
	metrics.RecordPreProxyDuration(integ.Name, handoffStart.Sub(start))
	preProxyRecorded = true
	proxy := integ.proxy
	if isWebSocket && integ.webSocketProxy != nil {
		proxy = integ.webSocketProxy
	}
	proxy.ServeHTTP(rec, r)
	logger.Info("upstream response", "integration", integ.Name, "status", rec.status)
}

// Round a positive delay up without overflowing or losing subsecond precision.
func retrySeconds(d time.Duration) string {
	return strconv.FormatInt(int64((d-1)/time.Second)+1, 10)
}

func integrationRateLimitKey(integrationName, callerKey string) string {
	return integrationName + ":" + callerKey
}
