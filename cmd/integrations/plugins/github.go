package plugins

import "fmt"

// GitHub returns an Integration configured for the GitHub API.
func GitHub(name, tokenRef, webhookSecretRef string) Integration {
	return Integration{
		Name:         name,
		Destination:  "https://api.github.com",
		InRateLimit:  100,
		OutRateLimit: 100,
		IncomingAuth: []AuthPluginConfig{{
			Type: "github_signature",
			Params: map[string]interface{}{
				"secrets": []string{webhookSecretRef},
			},
		}},
		OutgoingAuth: []AuthPluginConfig{{
			Type: "token",
			Params: map[string]interface{}{
				"secrets": []string{tokenRef},
				"header":  "Authorization",
				"prefix":  "token ",
			},
		}},
	}
}

func init() { Register("github", githubBuilder) }

func githubBuilder(args []string) (Integration, error) {
	f := newPresetFlags("github")
	token := f.apiToken()
	secret := f.webhook("webhook-secret")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *token == "" {
		return Integration{}, fmt.Errorf("-token is required")
	}
	return f.build(GitHub(f.name, *token, *secret), nil)
}
