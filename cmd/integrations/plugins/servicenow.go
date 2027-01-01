package plugins

// ServiceNow returns an Integration configured for the ServiceNow API.
func ServiceNow(name, domain, tokenRef string) (Integration, error) {
	return tenantToken(name, domain, tokenRef, "", "Bearer ")
}

func init() {
	Register("servicenow", tenantBuilder("servicenow", "ServiceNow instance domain, e.g. example.service-now.com", ServiceNow))
}
