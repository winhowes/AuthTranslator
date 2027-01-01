package githubsignature

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"

	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
)

// githubSigParams configures GitHub webhook signature validation.
type githubSigParams struct {
	Secrets []string `json:"secrets"`
	Header  string   `json:"header"`
	Prefix  string   `json:"prefix"`
}

type GitHubSignatureAuth struct{}

func (p *githubSigParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}}
}

func (g *GitHubSignatureAuth) Name() string { return "github_signature" }

func (g *GitHubSignatureAuth) RequiredParams() []string { return []string{"secrets"} }

func (g *GitHubSignatureAuth) OptionalParams() []string { return []string{"header", "prefix"} }

func (g *GitHubSignatureAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[githubSigParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	if p.Header == "" {
		p.Header = "X-Hub-Signature-256"
	}
	if p.Prefix == "" {
		p.Prefix = "sha256="
	}
	if !httpguts.ValidHeaderFieldName(p.Header) || !httpguts.ValidHeaderFieldValue(p.Prefix) {
		return nil, fmt.Errorf("invalid signature header or prefix")
	}
	return p, nil
}

func (g *GitHubSignatureAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	cfg, ok := p.(*githubSigParams)
	if !ok || cfg == nil {
		return false
	}
	verifier := authplugins.BodyHMAC{Header: cfg.Header, Prefix: cfg.Prefix, Secrets: cfg.Secrets, NewHash: sha256.New}
	return verifier.Verify(ctx, r, "")
}

// StripAuth removes the GitHub signature header from the request.
func (g *GitHubSignatureAuth) StripAuth(r *http.Request, p interface{}) {
	cfg, ok := p.(*githubSigParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&GitHubSignatureAuth{}) }
