package main

import (
	"errors"
	"net/http"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/metrics"
)

// Verify each credential before stripping it. The last identifying step
// supplies the caller for policy, rate limiting and outgoing credentials.
func (i *Integration) authenticateCaller(r *http.Request) (string, bool) {
	caller := "*"
	for _, step := range i.IncomingAuth {
		p := authplugins.GetIncoming(step.Type)
		id, ok := authplugins.AuthenticateRequest(p, r, step.parsed)
		if !ok {
			return "", false
		}
		if id != "" {
			caller = id
		}
		if stripper, ok := p.(authplugins.AuthStripper); ok {
			stripper.StripAuth(r, step.parsed)
		}
	}
	return caller, true
}

func (i *Integration) addCredentials(r *http.Request) (string, error) {
	for _, step := range i.OutgoingAuth {
		p := authplugins.GetOutgoing(step.Type)
		if p == nil {
			return step.Type, errors.New("outgoing plugin unavailable")
		}
		if err := p.AddAuth(r.Context(), r, step.parsed); err != nil {
			return step.Type, err
		}
	}
	return "", nil
}

// Return actionable status codes without disclosing plugin errors, which
// can contain secret references, request bytes or provider responses.
func outgoingFailure(err error) (int, string) {
	switch {
	case errors.Is(err, authplugins.ErrCallerRequired):
		return http.StatusForbidden, "caller cannot be delegated"
	case errors.Is(err, authplugins.ErrBodyTooLarge):
		return http.StatusRequestEntityTooLarge, "request body too large"
	case errors.Is(err, authplugins.ErrUnsupportedEncoding):
		return http.StatusUnsupportedMediaType, "unsupported request encoding"
	case errors.Is(err, authplugins.ErrInvalidRequest):
		return http.StatusBadRequest, "invalid request for outgoing authentication"
	default:
		return http.StatusBadGateway, "outgoing authentication failed"
	}
}

func authError(w http.ResponseWriter, integration string, status int, reason, metric string) {
	metrics.IncAuthFailure(integration)
	metrics.IncInternalResponse(integration, status, metric)
	w.Header().Set(upstreamErrorHeader, "false")
	w.Header().Set(errorReasonHeader, reason)
	http.Error(w, http.StatusText(status)+": "+reason+" for integration "+integration, status)
}
