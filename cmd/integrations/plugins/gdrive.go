package plugins

// GDrive returns an Integration configured for the Google Drive API.
func GDrive(name string) Integration {
	return Integration{
		Name:         name,
		Destination:  "https://www.googleapis.com/drive/v3",
		InRateLimit:  100,
		OutRateLimit: 100,
		OutgoingAuth: []AuthPluginConfig{{
			Type:   "gcp_token",
			Params: map[string]interface{}{},
		}},
	}
}

func init() { Register("gdrive", gdriveBuilder) }

func gdriveBuilder(args []string) (Integration, error) {
	f := newPresetFlags("gdrive")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	return f.build(GDrive(f.name), nil)
}
