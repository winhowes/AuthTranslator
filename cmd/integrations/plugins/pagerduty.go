package plugins

// PagerDuty returns an Integration configured for the PagerDuty API.
func PagerDuty(name, tokenRef string) Integration {
	return tokenPreset(name, "https://api.pagerduty.com", tokenRef, "Token token=")
}

func init() { Register("pagerduty", tokenBuilder("pagerduty", PagerDuty)) }
