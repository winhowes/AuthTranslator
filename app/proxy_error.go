package main

import (
	"net/http"
	"strconv"
	"time"

	"github.com/winhowes/AuthTranslator/app/metrics"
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

// All local responses use fixed reasons. Keep caller identities, internal
// routing details and provider errors out of bodies and shared caches.
func proxyError(w http.ResponseWriter, integration string, status int, reason, metric string) {
	metrics.IncInternalResponse(integration, status, metric)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set(upstreamErrorHeader, "false")
	h.Set(errorReasonHeader, reason)
	http.Error(w, http.StatusText(status)+": "+reason, status)
}

func rejectTarget(w http.ResponseWriter, integration string) {
	proxyError(w, integration, http.StatusBadRequest, "invalid request target", internalReasonInvalidRoute)
}

func rejectRateLimit(w http.ResponseWriter, integration string, wait time.Duration, reason, metric string) {
	metrics.IncRateLimit(integration)
	if wait > 0 {
		w.Header().Set("Retry-After", retrySeconds(wait))
	}
	proxyError(w, integration, http.StatusTooManyRequests, reason, metric)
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
	proxyError(w, integration, status, reason, metric)
}

// Round a positive delay up without overflowing or losing subsecond precision.
func retrySeconds(d time.Duration) string {
	return strconv.FormatInt(int64((d-1)/time.Second)+1, 10)
}
