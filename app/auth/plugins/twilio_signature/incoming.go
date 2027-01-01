package twiliosignature

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

type twilioSigParams struct {
	Secrets      []string `json:"secrets"`
	Header       string   `json:"header"`
	Algo         string   `json:"algo"`
	PublicOrigin string   `json:"public_origin"`
}

type TwilioSignatureAuth struct{}

func (p *twilioSigParams) IncomingFields() authplugins.IncomingFields {
	return authplugins.IncomingFields{Headers: []string{p.Header}}
}

func (t *TwilioSignatureAuth) Name() string             { return "twilio_signature" }
func (t *TwilioSignatureAuth) RequiredParams() []string { return []string{"secrets"} }
func (t *TwilioSignatureAuth) OptionalParams() []string {
	return []string{"header", "algo", "public_origin"}
}

func (t *TwilioSignatureAuth) ParseParams(m map[string]interface{}) (interface{}, error) {
	p, err := authplugins.ParseParams[twilioSigParams](m)
	if err != nil {
		return nil, err
	}
	if len(p.Secrets) == 0 {
		return nil, fmt.Errorf("missing secrets")
	}
	if p.Header == "" {
		p.Header = "X-Twilio-Signature"
	}
	if !httpguts.ValidHeaderFieldName(p.Header) {
		return nil, fmt.Errorf("invalid signature header")
	}
	if p.Algo == "" {
		p.Algo = "sha1"
	}
	if p.Algo != "sha1" && p.Algo != "sha256" {
		return nil, fmt.Errorf("Twilio algo must be sha1 or sha256")
	}
	if p.PublicOrigin != "" {
		u, err := url.Parse(p.PublicOrigin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || !httpguts.ValidHostHeader(u.Host) || u.User != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(p.PublicOrigin, "?#") {
			return nil, fmt.Errorf("public_origin must be an HTTPS origin")
		}
		p.PublicOrigin = "https://" + u.Host
	}
	return p, nil
}

// Twilio signs the external URL. An HTTP server normally receives only a
// request target. Use the configured origin behind a gateway, never forwarded
// client headers, and keep the escaped path and query in their original order.
func canonicalString(r *http.Request, origin string, body []byte) (string, bool) {
	if r.URL == nil || r.URL.Opaque != "" || r.URL.User != nil || r.URL.Fragment != "" {
		return "", false
	}
	if origin == "" {
		host := r.Host
		if host == "" {
			host = r.URL.Host
		}
		if host == "" || !httpguts.ValidHostHeader(host) {
			return "", false
		}
		scheme := "http"
		if r.TLS != nil || (r.RequestURI == "" && r.URL.Scheme == "https") {
			scheme = "https"
		}
		origin = scheme + "://" + host
	}
	base := origin + r.URL.RequestURI()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(r.Header.Values("Content-Type")) > 1 {
		return "", false
	}
	if hashes, ok := query["bodySHA256"]; ok {
		if len(hashes) != 1 || len(hashes[0]) != sha256.Size*2 {
			return "", false
		}
		want, err := hex.DecodeString(hashes[0])
		sum := sha256.Sum256(body)
		return base, err == nil && hmac.Equal(want, sum[:])
	}
	if len(body) == 0 {
		return base, true
	}
	form, ok := parseCanonicalForm(r, body)
	if !ok || len(form) == 0 {
		return "", false
	}
	keys := make([]string, 0, len(form))
	size := len(base)
	for k, values := range form {
		if k == "" || len(values) != 1 {
			return "", false
		}
		keys = append(keys, k)
		size += len(k) + len(values[0])
	}
	sort.Strings(keys)
	var s strings.Builder
	s.Grow(size)
	s.WriteString(base)
	for _, k := range keys {
		s.WriteString(k)
		s.WriteString(form[k][0])
	}
	return s.String(), true
}

func parseCanonicalForm(r *http.Request, body []byte) (url.Values, bool) {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return nil, false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return nil, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	return form, true
}

func (t *TwilioSignatureAuth) Authenticate(ctx context.Context, r *http.Request, params interface{}) bool {
	cfg, ok := params.(*twilioSigParams)
	if !ok || cfg == nil {
		return false
	}
	newHash, size := sha1.New, sha1.Size
	if cfg.Algo == "sha256" {
		newHash, size = sha256.New, sha256.Size
	}
	sig, ok := authplugins.Credential(r, cfg.Header, "")
	if !ok || len(sig) != base64.StdEncoding.EncodedLen(size) {
		return false
	}
	got, err := base64.StdEncoding.Strict().DecodeString(sig)
	if err != nil || len(got) != size {
		return false
	}
	body, err := authplugins.GetBody(r)
	if err != nil {
		return false
	}
	base, ok := canonicalString(r, cfg.PublicOrigin, body)
	if !ok {
		return false
	}
	for _, ref := range cfg.Secrets {
		secret, err := secrets.LoadSecret(ctx, ref)
		if err != nil {
			continue
		}
		mac := hmac.New(newHash, []byte(secret))
		mac.Write([]byte(base))
		if hmac.Equal(mac.Sum(nil), got) {
			return true
		}
	}
	return false
}

func (t *TwilioSignatureAuth) StripAuth(r *http.Request, params interface{}) {
	cfg, ok := params.(*twilioSigParams)
	if !ok || cfg == nil {
		return
	}
	cfg.IncomingFields().Strip(r)
}

func init() { authplugins.RegisterIncoming(&TwilioSignatureAuth{}) }
