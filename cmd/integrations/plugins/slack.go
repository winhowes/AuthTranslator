package plugins

import "fmt"

// Slack returns an Integration configured for the Slack API.
func Slack(name, tokenRef, signingSecretRef string) Integration {
	return Integration{
		Name:         name,
		Destination:  "https://slack.com/",
		InRateLimit:  100,
		OutRateLimit: 100,
		IncomingAuth: []AuthPluginConfig{{
			Type: "slack_signature",
			Params: map[string]interface{}{
				"secrets": []string{signingSecretRef},
			},
		}},
		OutgoingAuth: []AuthPluginConfig{{
			Type: "token",
			Params: map[string]interface{}{
				"secrets": []string{tokenRef},
				"header":  "Authorization",
				"prefix":  "Bearer ",
			},
		}},
	}
}

func init() { Register("slack", slackBuilder) }

func slackBuilder(args []string) (Integration, error) {
	f := newPresetFlags("slack")
	token := f.apiToken()
	sign := f.webhook("signing-secret")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *token == "" {
		return Integration{}, fmt.Errorf("-token is required")
	}
	return f.build(Slack(f.name, *token, *sign), nil)
}
