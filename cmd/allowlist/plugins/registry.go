package plugins

import (
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	_ "github.com/winhowes/AuthTranslator/app/integrations/plugins"
)

// CapabilitySpec describes a capability's parameters and rule generator.
type CapabilitySpec = integrationplugins.CapabilitySpec

func List() map[string]map[string]CapabilitySpec {
	return integrationplugins.AllCapabilities()
}

func Capability(integration, name string) (CapabilitySpec, bool) {
	_, spec, ok := integrationplugins.ResolveCapability(integration, name)
	return spec, ok
}

// CapabilityName treats the short and qualified spelling of a local grant
// as the same permission when replacing or removing it.
func CapabilityName(integration, name string) string {
	canonical, _, _ := integrationplugins.ResolveCapability(integration, name)
	return canonical
}

func ValidateCapability(integration string, cap CapabilityConfig) error {
	_, err := integrationplugins.GenerateCapability(integration, cap)
	return err
}
