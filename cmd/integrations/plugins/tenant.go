package plugins

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// A tenant flag selects a single HTTPS origin. Only the preset supplies the
// base path. Do not echo URL parse errors, which can contain credentials.
func tenantOrigin(domain string) (*url.URL, error) {
	if !strings.Contains(domain, "://") {
		domain = "https://" + domain
	}
	u, err := url.Parse(domain)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(domain, "?#") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || !endpoint.ValidAuthority(u, u.Hostname()) {
		return nil, errors.New("-domain must be a hostname or HTTPS origin with an optional port")
	}
	u.Path = ""
	return u, nil
}

func tenantToken(name, domain, tokenRef, basePath, prefix string) (Integration, error) {
	origin, err := tenantOrigin(domain)
	if err != nil {
		return Integration{}, err
	}
	return tokenPreset(name, origin.String()+basePath, tokenRef, prefix), nil
}

func tokenPreset(name, destination, tokenRef, prefix string) Integration {
	return Integration{
		Name:         name,
		Destination:  destination,
		InRateLimit:  100,
		OutRateLimit: 100,
		OutgoingAuth: []AuthPluginConfig{{
			Type: "token",
			Params: map[string]any{
				"secrets": []string{tokenRef},
				"header":  "Authorization",
				"prefix":  prefix,
			},
		}},
	}
}

var cloudIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// Atlassian OAuth routes include both the product and tenant. Never append
// a caller-provided path to the shared gateway.
func atlassianToken(product, name, tokenRef, domain, cloudID string) (Integration, error) {
	if cloudID != "" {
		if domain != "" || !cloudIDPattern.MatchString(cloudID) {
			return Integration{}, errors.New("provide one valid -cloud-id or -domain")
		}
		return tokenPreset(name, "https://api.atlassian.com/ex/"+product+"/"+cloudID, tokenRef, "Bearer "), nil
	}
	if domain == "" {
		return Integration{}, errors.New("provide -cloud-id for Atlassian Cloud or -domain for a custom site")
	}
	origin, err := tenantOrigin(domain)
	if err != nil {
		return Integration{}, err
	}
	if strings.EqualFold(origin.Hostname(), "api.atlassian.com") {
		return Integration{}, errors.New("use -cloud-id for the shared Atlassian gateway")
	}
	return tokenPreset(name, origin.String(), tokenRef, "Bearer "), nil
}
