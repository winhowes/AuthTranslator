package plugins

// OpenAI returns an Integration configured for the OpenAI API.
func OpenAI(name, tokenRef string) Integration {
	return tokenPreset(name, "https://api.openai.com", tokenRef, "Bearer ")
}

func init() { Register("openai", tokenBuilder("openai", OpenAI)) }
