package plugins

// Workday returns an Integration configured for the Workday API.
func Workday(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "/api", "Bearer ")
}

func init() {
	Register("workday", tenantBuilder("workday", "workday domain, e.g. myorg.workday.com", Workday))
}
