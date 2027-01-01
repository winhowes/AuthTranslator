package plugins

import (
	"flag"
	"fmt"
)

// Okta returns an Integration configured for the Okta API.
func Okta(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "", "SSWS ")
}

func init() { Register("okta", oktaBuilder) }

func oktaBuilder(args []string) (Integration, error) {
	fs := flag.NewFlagSet("okta", flag.ContinueOnError)
	name := fs.String("name", "okta", "integration name")
	domain := fs.String("domain", "", "okta domain, e.g. myorg.okta.com")
	token := fs.String("token", "", "secret reference for API token")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if *token == "" || *domain == "" {
		return Integration{}, fmt.Errorf("-token and -domain are required")
	}
	return Okta(*name, *domain, *token)
}
