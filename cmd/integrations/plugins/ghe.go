package plugins

import (
	"flag"
	"fmt"
)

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
	fs := flag.NewFlagSet("ghe", flag.ContinueOnError)
	name := fs.String("name", "ghe", "integration name")
	domain := fs.String("domain", "", "GitHub Enterprise domain")
	token := fs.String("token", "", "secret reference for API token")
	secret := fs.String("webhook-secret", "", "secret reference for webhook secret")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if *domain == "" || *token == "" || *secret == "" {
		return Integration{}, fmt.Errorf("-domain, -token and -webhook-secret are required")
	}
	return GitHubEnterprise(*name, *domain, *token, *secret)
}
