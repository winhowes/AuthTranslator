package plugins

// SendGrid returns an Integration configured for the SendGrid API.
func SendGrid(name, tokenRef string) Integration {
	return tokenPreset(name, "https://api.sendgrid.com", tokenRef, "Bearer ")
}

func init() { Register("sendgrid", tokenBuilder("sendgrid", SendGrid)) }
