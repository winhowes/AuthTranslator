package plugins

import (
	"flag"
	"fmt"
)

// Jira selects a custom site or a tenant on the shared Atlassian gateway.
func Jira(name, tokenRef, domain, cloudID string) (Integration, error) {
	return atlassianToken("jira", name, tokenRef, domain, cloudID)
}

func init() { Register("jira", jiraBuilder) }

func jiraBuilder(args []string) (Integration, error) {
	fs := flag.NewFlagSet("jira", flag.ContinueOnError)
	name := fs.String("name", "jira", "integration name")
	token := fs.String("token", "", "secret reference for API token")
	domain := fs.String("domain", "", "custom site hostname or HTTPS origin")
	cloudID := fs.String("cloud-id", "", "Atlassian Cloud site ID")
	if err := ParseFlags(fs, args); err != nil {
		return Integration{}, err
	}
	if *token == "" {
		return Integration{}, fmt.Errorf("-token is required")
	}
	return Jira(*name, *token, *domain, *cloudID)
}
