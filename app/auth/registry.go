package authplugins

import (
	"context"
	"errors"
	"net/http"
)

// IncomingAuthPlugin processes authentication from incoming callers.
// ParseParams should validate and convert the raw parameter map into a
// plugin-specific configuration struct.
type IncomingAuthPlugin interface {
	Name() string
	ParseParams(map[string]interface{}) (interface{}, error)
	Authenticate(ctx context.Context, r *http.Request, params interface{}) bool
	RequiredParams() []string
	OptionalParams() []string
}

// ProviderConfig lets a parsed plugin own a private HTTP connection pool.
// The proxy prepares it before publishing a route and retires idle
// connections on replacement without interrupting active requests.
type ProviderConfig interface {
	PrepareProvider() error
	CloseIdleConnections()
}

// Identifier is implemented by incoming auth plugins that can derive a caller
// identifier from the request. The identifier is used by allowlist checks.
type Identifier interface {
	Identify(r *http.Request, params interface{}) (string, bool)
}

// FixedCaller assigns a label to a verified credential, for example a
// service token and its rotation keys. An empty label keeps it anonymous.
type FixedCaller interface {
	FixedCallerID() string
}

// CallerAuthenticator verifies a credential and returns the caller in a
// single step. A successful result always requires an identified caller.
type CallerAuthenticator interface {
	AuthenticateCaller(context.Context, *http.Request, any) (string, bool)
}

// CanIdentify reports whether this step can supply a policy caller.
func CanIdentify(p IncomingAuthPlugin, cfg any) bool {
	switch p.(type) {
	case Identifier, CallerAuthenticator:
		return true
	}
	fixed, ok := cfg.(FixedCaller)
	return ok && fixed.FixedCallerID() != ""
}

// AuthenticateRequest obtains the caller before credentials are stripped.
// Plugins without a mandatory identity can still authenticate anonymously.
func AuthenticateRequest(p IncomingAuthPlugin, r *http.Request, cfg any) (string, bool) {
	if p == nil {
		return "", false
	}
	if combined, ok := p.(CallerAuthenticator); ok {
		id, verified := combined.AuthenticateCaller(r.Context(), r, cfg)
		if !verified || !ValidCallerID(id) {
			return "", false
		}
		return id, true
	}
	if !p.Authenticate(r.Context(), r, cfg) {
		return "", false
	}

	// A plugin-derived identity takes precedence over a fixed label.
	var id string
	if provider, ok := p.(Identifier); ok {
		var found bool
		if id, found = provider.Identify(r, cfg); !found {
			return "", true
		}
	} else if fixed, ok := cfg.(FixedCaller); ok {
		id = fixed.FixedCallerID()
		if id == "" {
			return "", true
		}
	} else {
		return "", true
	}
	if !ValidCallerID(id) {
		return "", false
	}
	return id, true
}

// IncomingFields describes credentials removed after an incoming check.
// ProvidesVerifiedToken means the step can supply a subject token for an
// OAuth exchange. The verified subject must still match the request caller.
type IncomingFields struct {
	Headers []string
	// Cookie is a single session cookie removed independently of Headers.
	Cookie string
	// CredentialPrefix identifies an HTTP credential scheme for a single
	// input field. Leave it empty for raw keys and signature formats.
	CredentialPrefix      string
	ProvidesVerifiedToken bool
	// RequiresClientCertificate marks checks that need a listener client CA.
	RequiresClientCertificate bool
}

// Strip removes the same fields reported by the configuration checker.
func (f IncomingFields) Strip(r *http.Request) {
	if f.Cookie != "" {
		stripCookie(r.Header, f.Cookie)
	}
	for _, header := range f.Headers {
		r.Header.Del(header)
	}
}

// FieldReader lets parsed plugin parameters describe their inputs.
type FieldReader interface {
	IncomingFields() IncomingFields
}

// AuthStripper is optionally implemented by incoming auth plugins that wish to
// remove authentication data from the request after it has been verified.
// The proxy calls this after authentication and caller identification.
type AuthStripper interface {
	StripAuth(r *http.Request, params interface{})
}

// Outgoing plugins may wrap these errors to distinguish an unsatisfied
// caller requirement or invalid request from an upstream credential failure.
var (
	ErrCallerRequired      = errors.New("missing or mismatched caller identity or credential")
	ErrInvalidRequest      = errors.New("invalid request for outgoing authentication")
	ErrUnsupportedEncoding = errors.New("unsupported request encoding")
)

// OutgoingAuthPlugin applies authentication to outbound requests.
type OutgoingAuthPlugin interface {
	Name() string
	ParseParams(map[string]interface{}) (interface{}, error)
	AddAuth(ctx context.Context, r *http.Request, params interface{}) error
	RequiredParams() []string
	OptionalParams() []string
}

// OutgoingFields describes a plugin's mutations and caller dependencies.
type OutgoingFields struct {
	// CredentialRefs opts a step into integration-wide selection. Pass
	// this ordered list to secrets.PrepareSecret with the AddAuth context.
	CredentialRefs        []string
	Headers               []string
	ChangesBody           bool
	SignsBody             bool
	RequiresCallerID      bool
	RequiresVerifiedToken bool
	RefreshStore          string
	AccessCache           string
}

// FieldWriter can be implemented by parsed outgoing parameters. The proxy
// validates the full chain before publishing it, including default headers.
type FieldWriter interface {
	OutgoingFields() OutgoingFields
}

// CredentialInvalidator is an optional outgoing plugin hook. A 401 from
// the upstream can retire the exact credential sent without replaying the
// request or invalidating a newer credential from another request.
type CredentialInvalidator interface {
	Invalidate(r *http.Request, params any)
}

var incomingRegistry = map[string]IncomingAuthPlugin{}
var outgoingRegistry = map[string]OutgoingAuthPlugin{}

// RegisterIncoming registers an incoming auth plugin.
func RegisterIncoming(p IncomingAuthPlugin) { incomingRegistry[p.Name()] = p }

// RegisterOutgoing registers an outgoing auth plugin.
func RegisterOutgoing(p OutgoingAuthPlugin) { outgoingRegistry[p.Name()] = p }

// GetIncoming retrieves an incoming auth plugin by name.
func GetIncoming(name string) IncomingAuthPlugin { return incomingRegistry[name] }

// GetOutgoing retrieves an outgoing auth plugin by name.
func GetOutgoing(name string) OutgoingAuthPlugin { return outgoingRegistry[name] }
