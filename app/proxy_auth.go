package main

import (
	"errors"
	"net/http"
	"strings"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/metrics"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Verify each credential before stripping it. The last identifying step
// supplies the caller for policy, rate limiting and outgoing credentials.
// On failure only the failing step can tell the client how to authenticate.
func (i *Integration) authenticateCaller(r *http.Request) (caller string, failed *AuthPluginConfig) {
	caller = "*"
	for index := range i.IncomingAuth {
		step := &i.IncomingAuth[index]
		p := authplugins.GetIncoming(step.Type)
		id, ok := authplugins.AuthenticateRequest(p, r, step.parsed)
		if !ok {
			return "", step
		}
		if id != "" {
			caller = id
		}
		if stripper, ok := p.(authplugins.AuthStripper); ok {
			stripper.StripAuth(r, step.parsed)
		}
	}
	return caller, nil
}

// Advertise only standard Authorization schemes the client can supply.
// In particular, never prompt for a password on a custom header or use a
// configurable prefix as the challenge. Route names are validated ASCII.
func (step *AuthPluginConfig) challenge(realm string) string {
	reader, ok := step.parsed.(authplugins.FieldReader)
	if !ok {
		return ""
	}
	fields := reader.IncomingFields()
	if len(fields.Headers) != 1 || !strings.EqualFold(fields.Headers[0], "Authorization") {
		return ""
	}
	switch {
	case step.Type == "basic" && strings.EqualFold(fields.CredentialPrefix, "Basic "):
		return `Basic realm="` + realm + `"`
	case step.Type != "basic" && strings.EqualFold(fields.CredentialPrefix, "Bearer "):
		return `Bearer realm="` + realm + `"`
	default:
		return ""
	}
}

var (
	errAffinityCaller = errors.New("sticky credentials require a verified caller ID")
	errAffinityHeader = errors.New("expected one X-AT-Affinity header")
)

// Use the post-policy identity. A client header can subdivide a shared
// login only on routes that opt into it. It never supplies a caller ID.
func (i *Integration) addCredentials(r *http.Request) (string, error) {
	values := r.Header[affinityHeader]
	delete(r.Header, affinityHeader)
	selected := r.Context()
	if i.credentials != nil {
		caller := metrics.Caller(selected)
		var session string
		switch i.CredentialSelection {
		case secrets.Sticky:
			if caller == "" || caller == "*" {
				return "credential_selection", errAffinityCaller
			}
		case secrets.StickyHeader:
			if len(values) != 1 || strings.TrimSpace(values[0]) == "" || strings.Contains(values[0], ",") {
				return "credential_selection", errAffinityHeader
			}
			session = values[0]
		}
		selected = i.credentials.Select(selected, caller, session)
	}

	for _, step := range i.OutgoingAuth {
		p := authplugins.GetOutgoing(step.Type)
		if p == nil {
			return step.Type, errors.New("outgoing plugin unavailable")
		}
		ctx := r.Context()
		if step.pooled {
			ctx = selected
		}
		if err := p.AddAuth(ctx, r, step.parsed); err != nil {
			return step.Type, err
		}
	}
	return "", nil
}

// Return actionable status codes without disclosing plugin errors, which
// can contain secret references, request bytes or provider responses.
func outgoingFailure(err error) (int, string) {
	switch {
	case errors.Is(err, errAffinityCaller):
		return http.StatusForbidden, errAffinityCaller.Error()
	case errors.Is(err, errAffinityHeader):
		return http.StatusBadRequest, errAffinityHeader.Error()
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
	proxyError(w, integration, status, reason, metric)
}
