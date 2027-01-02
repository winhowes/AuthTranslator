package oauth2

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/auth/plugins/jwt"
	"github.com/winhowes/AuthTranslator/app/internal/credentials"
	"github.com/winhowes/AuthTranslator/app/internal/tokenbox"
	"github.com/winhowes/AuthTranslator/app/metrics"
)

// A prepared grant describes the token request before inserting an
// individual assertion or the current member of a refresh-token chain.
type preparedGrant struct {
	cfg    *oauth2Params
	form   url.Values
	client preparedClient
	signer jwt.PreparedSigner
}

func (cfg *oauth2Params) resolveGrant(ctx context.Context) (*preparedGrant, error) {
	form := url.Values{}
	form.Set("grant_type", cfg.GrantType)
	if cfg.Scope != "" {
		form.Set("scope", cfg.Scope)
	}
	if len(cfg.Audience) != 0 {
		form["audience"] = cfg.Audience
	}
	if len(cfg.Resource) != 0 {
		form["resource"] = cfg.Resource
	}
	for k, v := range cfg.ExtraParams {
		form.Set(k, v)
	}
	g := &preparedGrant{cfg: cfg, form: form}
	var err error
	switch cfg.GrantType {
	case bearerGrant:
		g.signer, err = cfg.grantSigner.Prepare(ctx)
		if err != nil {
			return nil, errors.New("cannot sign OAuth grant assertion")
		}
	case exchangeGrant:
		var token string
		if cfg.SubjectTokenFromCaller {
			var ok bool
			token, ok = authplugins.VerifiedToken(ctx, metrics.Caller(ctx))
			if !ok {
				return nil, authplugins.ErrCallerRequired
			}
		} else {
			token, err = credential(ctx, cfg.SubjectToken, "subject_token")
			if err != nil {
				return nil, err
			}
		}
		form.Set("subject_token", token)
		form.Set("subject_token_type", cfg.SubjectTokenType)
		if cfg.ActorToken != "" {
			actor, err := credential(ctx, cfg.ActorToken, "actor_token")
			if err != nil {
				return nil, err
			}
			form.Set("actor_token", actor)
			form.Set("actor_token_type", cfg.ActorTokenType)
		}
		if cfg.RequestedTokenType != "" {
			form.Set("requested_token_type", cfg.RequestedTokenType)
		}
	}
	g.client, err = cfg.resolve(ctx)
	return g, err
}

func (g *preparedGrant) request(ctx context.Context, refreshToken string) (providerRequest, error) {
	switch g.cfg.GrantType {
	case "refresh_token":
		g.form.Set("refresh_token", refreshToken)
	case bearerGrant:
		assertion, err := g.signer.Sign("")
		if err != nil {
			return providerRequest{}, errors.New("cannot sign OAuth grant assertion")
		}
		g.form.Set("assertion", assertion)
	}
	return g.cfg.request(ctx, g.cfg.TokenURL, g.form, g.client)
}

// Scope order and repetition do not change a requested set. Keep the
// issuer's default distinct from every explicit set and preserve the wire
// request, including case, repeated resources and provider-specific fields.
func (g *preparedGrant) cacheKey(seed string) []byte {
	form := g.form
	if scope := form.Get("scope"); scope != "" {
		scopes := strings.Split(scope, " ")
		slices.Sort(scopes)
		form = maps.Clone(form)
		form.Set("scope", strings.Join(slices.Compact(scopes), " "))
	}
	p := g.cfg
	return tokenbox.Digest("AuthTranslator OAuth access v1", p.TokenURL, p.ClientID, p.ClientAuth,
		form.Encode(), seed, g.client.secret, g.client.assertion.CacheIdentity(),
		g.signer.CacheIdentity(), p.TLSIdentity())
}

func (p *oauth2Params) sharedGrant(ctx context.Context) (credentials.AccessGrant, error) {
	g, err := p.resolveGrant(ctx)
	if err != nil {
		return credentials.AccessGrant{}, err
	}
	var seed string
	var observe func()
	if p.rotation != nil {
		seed, err = credential(ctx, p.RefreshToken, "refresh_token")
		if err != nil {
			return credentials.AccessGrant{}, err
		}
		observe = func() { p.store.Observe(p.TokenURL, p.ClientID, seed) }
	}
	return credentials.AccessGrant{
		Key:     g.cacheKey(seed),
		Observe: observe,
		Fetch: func() (string, time.Time, error) {
			var token issuedToken
			var err error
			if p.rotation != nil {
				token, err = g.refreshStored(ctx, seed)
			} else {
				token, err = g.fetch(ctx, "")
			}
			return token.accessToken, token.exp, err
		},
	}, nil
}
