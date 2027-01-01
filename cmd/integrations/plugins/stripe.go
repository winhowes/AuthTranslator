package plugins

// Stripe returns an Integration configured for the Stripe API.
func Stripe(name, tokenRef string) Integration {
	return tokenPreset(name, "https://api.stripe.com", tokenRef, "Bearer ")
}

func init() { Register("stripe", tokenBuilder("stripe", Stripe)) }
