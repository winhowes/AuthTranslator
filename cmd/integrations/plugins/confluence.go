package plugins

// Confluence selects a custom site or a tenant on the shared Atlassian gateway.
func Confluence(name, tokenRef, domain, cloudID string) (Integration, error) {
	return atlassianToken("confluence", name, tokenRef, domain, cloudID)
}

func init() { Register("confluence", atlassianBuilder("confluence", Confluence)) }
