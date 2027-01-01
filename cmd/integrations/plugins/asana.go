package plugins

// Asana returns an Integration configured for the Asana API.
func Asana(name, tokenRef string) Integration {
	return tokenPreset(name, "https://app.asana.com/api/1.0", tokenRef, "Bearer ")
}

func init() { Register("asana", tokenBuilder("asana", Asana)) }
