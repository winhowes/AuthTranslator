package plugins

// Okta returns an Integration configured for the Okta API.
func Okta(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "", "SSWS ")
}

func init() { Register("okta", tenantBuilder("okta", "okta domain, e.g. myorg.okta.com", Okta)) }
