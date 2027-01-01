package plugins

import (
	"flag"
	"fmt"
)

// Linear authenticates to Linear with an OAuth access token.
func Linear(name, tokenRef string) Integration {
	return Integration{
		Name:         name,
		Destination:  "https://api.linear.app",
		InRateLimit:  100,
		OutRateLimit: 100,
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

func init() { Register("linear", linearBuilder) }

func linearBuilder(args []string) (Integration, error) {
	fs := flag.NewFlagSet("linear", flag.ContinueOnError)
	name := fs.String("name", "linear", "integration name")
	token := fs.String("token", "", "secret reference for OAuth access token")
	apiKey := fs.String("api-key", "", "secret reference for personal API key")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if (*token == "") == (*apiKey == "") {
		return Integration{}, fmt.Errorf("provide exactly one of -token or -api-key")
	}
	if *apiKey != "" {
		i := Linear(*name, *apiKey)
		delete(i.OutgoingAuth[0].Params, "prefix")
		return i, nil
	}
	return Linear(*name, *token), nil
}
