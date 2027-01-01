package plugins

import "fmt"

// Datadog returns an Integration configured for the Datadog API.
func Datadog(name, apiKeyRef, appKeyRef string) Integration {
	return Integration{
		Name:         name,
		Destination:  "https://api.datadoghq.com",
		InRateLimit:  100,
		OutRateLimit: 100,
		OutgoingAuth: []AuthPluginConfig{
			{
				Type: "token",
				Params: map[string]interface{}{
					"secrets": []string{apiKeyRef},
					"header":  "DD-API-KEY",
				},
			},
			{
				Type: "token",
				Params: map[string]interface{}{
					"secrets": []string{appKeyRef},
					"header":  "DD-APPLICATION-KEY",
				},
			},
		},
	}
}

func init() { Register("datadog", datadogBuilder) }

func datadogBuilder(args []string) (Integration, error) {
	f := newPresetFlags("datadog")
	api := f.credential(0, "api-key", "secret reference for API key")
	app := f.credential(1, "app-key", "secret reference for application key")
	if err := f.parse(args); err != nil {
		return Integration{}, err
	}
	if *api == "" || *app == "" {
		return Integration{}, fmt.Errorf("-api-key and -app-key are required")
	}
	return f.build(Datadog(f.name, *api, *app), nil)
}
