package plugins

import (
	"flag"
	"fmt"
)

// ServiceNow returns an Integration configured for the ServiceNow API.
func ServiceNow(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "", "Bearer ")
}

func init() { Register("servicenow", servicenowBuilder) }

func servicenowBuilder(args []string) (Integration, error) {
	fs := flag.NewFlagSet("servicenow", flag.ContinueOnError)
	name := fs.String("name", "servicenow", "integration name")
	domain := fs.String("domain", "", "ServiceNow instance domain, e.g. example.service-now.com")
	token := fs.String("token", "", "secret reference for API token")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if *token == "" || *domain == "" {
		return Integration{}, fmt.Errorf("-token and -domain are required")
	}
	return ServiceNow(*name, *domain, *token)
}
