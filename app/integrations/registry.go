package integrationplugins

import (
	"fmt"
	"slices"
	"strings"
)

const GlobalIntegration = "*"
const DangerouslyAllowFullAccess = "dangerously_allow_full_access"

// CapabilityConfig defines a named capability and optional parameters.
type CapabilityConfig struct {
	Name   string                 `json:"name" yaml:"name"`
	Params map[string]interface{} `json:"params" yaml:"params,omitempty"`
}

// CapabilitySpec converts capability params into call rules.
type CapabilitySpec struct {
	Params   []string
	Generate func(map[string]interface{}) ([]CallRule, error)
}

var capabilityRegistry = map[string]map[string]CapabilitySpec{}

func RegisterCapability(integration, name string, spec CapabilitySpec) {
	if capabilityRegistry[integration] == nil {
		capabilityRegistry[integration] = map[string]CapabilitySpec{}
	}
	capabilityRegistry[integration][name] = spec
}

// ResolveCapability looks up a grant and returns its stable name for edits.
// Keep literal plugin names (including dotted names) ahead of qualification.
// For a named route such as "slack-prod", "slack.post_as" explicitly selects
// the Slack generator. Never infer a provider from a route name or hostname.
func ResolveCapability(integration, name string) (string, CapabilitySpec, bool) {
	if spec, ok := capabilityRegistry[integration][name]; ok {
		return name, spec, true
	}
	if spec, ok := capabilityRegistry[GlobalIntegration][name]; ok {
		return name, spec, true
	}
	provider, action, qualified := strings.Cut(name, ".")
	if !qualified || provider == "" || provider == GlobalIntegration || action == "" {
		return name, CapabilitySpec{}, false
	}
	spec, ok := capabilityRegistry[provider][action]
	if ok && provider == integration {
		return action, spec, true
	}
	return name, spec, ok
}

// GenerateCapability validates the same parameters and generates the same
// rules for the allowlist editor and the runtime.
func GenerateCapability(integration string, cap CapabilityConfig) ([]CallRule, error) {
	_, spec, ok := ResolveCapability(integration, cap.Name)
	if !ok {
		return nil, fmt.Errorf("unknown capability %s for integration %s", cap.Name, integration)
	}
	for param := range cap.Params {
		if !slices.Contains(spec.Params, param) {
			return nil, fmt.Errorf("unknown param %s for capability %s", param, cap.Name)
		}
	}
	if spec.Generate == nil {
		return nil, fmt.Errorf("capability %s has no rule generator", cap.Name)
	}
	rules, err := spec.Generate(cap.Params)
	if err != nil {
		return nil, fmt.Errorf("invalid params for capability %s: %w", cap.Name, err)
	}
	return rules, nil
}

func CapabilitiesFor(integration string) map[string]CapabilitySpec {
	return capabilityRegistry[integration]
}

// ExpandCapabilities previews grants, skipping invalid ones. Policy loading
// uses GenerateCapability directly and reports any validation error.
func ExpandCapabilities(integration string, callers []CallerConfig) []CallerConfig {
	for i := range callers {
		for _, cap := range callers[i].Capabilities {
			rules, err := GenerateCapability(integration, cap)
			if err != nil {
				continue
			}
			callers[i].Rules = append(callers[i].Rules, rules...)
		}
		callers[i].Capabilities = nil
	}
	return callers
}

// AllCapabilities exposes capability names for CLI usage.
func AllCapabilities() map[string]map[string]CapabilitySpec {
	return capabilityRegistry
}
