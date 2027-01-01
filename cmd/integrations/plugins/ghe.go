package plugins

import "fmt"

// GitHubEnterprise pins both the API origin and the webhook verifier.
func GitHubEnterprise(name, domain, tokenRef, webhookSecretRef string) (Integration, error) {
	i, err := tenantToken(name, domain, tokenRef, "/api/v3", "token ")
	if err != nil {
		return Integration{}, err
	}
	i.IncomingAuth = []AuthPluginConfig{{
		Type: "github_signature",
		Params: map[string]interface{}{
			"secrets": []string{webhookSecretRef},
		},
	}}
	return i, nil
}

func init() { Register("ghe", gheBuilder) }

func gheBuilder(args []string) (Integration, error) {
	f := newPresetFlags("ghe")
	domain := f.String("domain", "", "GitHub Enterprise domain")
	token := f.apiToken()
	secret := f.webhook("webhook-secret")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *domain == "" || *token == "" {
		return Integration{}, fmt.Errorf("-domain and -token are required")
	}
	return f.build(GitHubEnterprise(f.name, *domain, *token, *secret))
}
