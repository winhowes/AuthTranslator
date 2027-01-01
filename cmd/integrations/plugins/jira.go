package plugins

// Jira selects a custom site or a tenant on the shared Atlassian gateway.
func Jira(name, tokenRef, domain, cloudID string) (Integration, error) {
	return atlassianToken("jira", name, tokenRef, domain, cloudID)
}

func init() { Register("jira", atlassianBuilder("jira", Jira)) }
