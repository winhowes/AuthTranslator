package plugins

// Zendesk returns an Integration configured for the Zendesk API.
func Zendesk(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "", "Bearer ")
}

func init() {
	Register("zendesk", tenantBuilder("zendesk", "Zendesk domain, e.g. example.zendesk.com", Zendesk))
}
