package plugins

import (
	"flag"
	"fmt"
)

// Confluence selects a custom site or a tenant on the shared Atlassian gateway.
func Confluence(name, tokenRef, domain, cloudID string) (Integration, error) {
	return atlassianToken("confluence", name, tokenRef, domain, cloudID)
}

func init() { Register("confluence", confluenceBuilder) }

func confluenceBuilder(args []string) (Integration, error) {
	fs := flag.NewFlagSet("confluence", flag.ContinueOnError)
	name := fs.String("name", "confluence", "integration name")
	token := fs.String("token", "", "secret reference for API token")
	domain := fs.String("domain", "", "custom site hostname or HTTPS origin")
	cloudID := fs.String("cloud-id", "", "Atlassian Cloud site ID")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if *token == "" {
		return Integration{}, fmt.Errorf("-token is required")
	}
	return Confluence(*name, *token, *domain, *cloudID)
}
