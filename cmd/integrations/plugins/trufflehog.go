package plugins

// TruffleHog returns an Integration configured for the TruffleHog API.
func TruffleHog(name, tokenRef string) Integration {
	return tokenPreset(name, "https://trufflehog.cloud", tokenRef, "Bearer ")
}

func init() { Register("trufflehog", tokenBuilder("trufflehog", TruffleHog)) }
