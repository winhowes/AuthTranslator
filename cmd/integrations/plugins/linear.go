package plugins

import "fmt"

// Linear authenticates to Linear with an OAuth access token.
func Linear(name, tokenRef string) Integration {
	return tokenPreset(name, "https://api.linear.app", tokenRef, "Bearer ")
}

func init() { Register("linear", linearBuilder) }

func linearBuilder(args []string) (Integration, error) {
	f := newPresetFlags("linear")
	token := f.credential(0, "token", "secret reference for OAuth access token")
	apiKey := f.credential(0, "api-key", "secret reference for personal API key")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if (*token == "") == (*apiKey == "") {
		return Integration{}, fmt.Errorf("provide exactly one of -token or -api-key")
	}
	if *apiKey != "" {
		i := Linear(f.name, *apiKey)
		delete(i.OutgoingAuth[0].Params, "prefix")
		return f.build(i, nil)
	}
	return f.build(Linear(f.name, *token), nil)
}
