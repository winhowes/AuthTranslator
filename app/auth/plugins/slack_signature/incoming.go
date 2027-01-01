package slacksignature

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
)

// slackSigParams holds config for Slack signature validation.
type slackSigParams struct {
	Secrets         []string `json:"secrets"`
	Version         string   `json:"version"`
	SigHeader       string   `json:"sig_header"`
	TimestampHeader string   `json:"ts_header"`
	Tolerance       int64    `json:"tolerance"`
}

type SlackSignatureAuth struct{}

func (p *slackSigParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.SigHeader, p.TimestampHeader}}
}

func (s *SlackSignatureAuth) Name() string { return "slack_signature" }

func (s *SlackSignatureAuth) RequiredParams() []string { return []string{"secrets"} }

func (s *SlackSignatureAuth) OptionalParams() []string {
	return []string{"version", "sig_header", "ts_header", "tolerance"}
}

func (s *SlackSignatureAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[slackSigParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	if p.Version == "" {
		p.Version = "v0"
	}
	if p.SigHeader == "" {
		p.SigHeader = "X-Slack-Signature"
	}
	if p.TimestampHeader == "" {
		p.TimestampHeader = "X-Slack-Request-Timestamp"
	}
	if p.Tolerance == 0 {
		p.Tolerance = 300
	}
	if !httpguts.ValidHeaderFieldName(p.SigHeader) || !httpguts.ValidHeaderFieldName(p.TimestampHeader) || strings.EqualFold(p.SigHeader, p.TimestampHeader) || !httpguts.ValidHeaderFieldName(p.Version) || p.Tolerance < 0 {
		return nil, fmt.Errorf("invalid Slack signature settings")
	}
	return p, nil
}

func (s *SlackSignatureAuth) Authenticate(ctx context.Context, r *http.Request, p interface{}) bool {
	cfg, ok := p.(*slackSigParams)
	if !ok || cfg == nil {
		return false
	}
	tsStr, ok := authplugins.Credential(r, cfg.TimestampHeader, "")
	if !ok {
		return false
	}
	ts, err := strconv.ParseUint(tsStr, 10, 63)
	if err != nil || tsStr[0] == '0' {
		return false
	}
	if abs(time.Now().Unix()-int64(ts)) > cfg.Tolerance {
		return false
	}
	verifier := authplugins.BodyHMAC{Header: cfg.SigHeader, Prefix: cfg.Version + "=", Secrets: cfg.Secrets, NewHash: sha256.New}
	return verifier.Verify(ctx, r, cfg.Version+":"+tsStr+":")
}

// StripAuth removes the Slack signature and timestamp headers from the request.
func (s *SlackSignatureAuth) StripAuth(r *http.Request, p interface{}) {
	cfg, ok := p.(*slackSigParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func abs(i int64) int64 {
	if i < 0 {
		if i == math.MinInt64 {
			return math.MaxInt64
		}
		return -i
	}
	return i
}

func init() { authplugins.RegisterIncoming(&SlackSignatureAuth{}) }
