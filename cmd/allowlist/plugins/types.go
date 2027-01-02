package plugins

import (
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// CallerConfig mirrors the server structure for CLI use.
type CallerConfig struct {
	ID           string             `json:"id,omitempty" yaml:"id,omitempty"`
	IDRegex      configfile.Pattern `json:"id_regex,omitempty" yaml:"id_regex,omitempty"`
	Capabilities []CapabilityConfig `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Rules        Rules              `json:"rules,omitempty" yaml:"rules,omitempty"`
}

type CapabilityConfig = integrationplugins.CapabilityConfig

// Rules distinguishes an absent field from an explicit empty list. An
// empty list denies this caller without falling back to wildcard permissions.
type Rules []CallRule

func (r Rules) IsZero() bool { return r == nil }

// Editing a capability must preserve all fields on explicit rules.
type CallRule = integrationplugins.CallRule
type RequestConstraint = integrationplugins.RequestConstraint

type AllowlistEntry struct {
	Integration string         `json:"integration" yaml:"integration"`
	Callers     []CallerConfig `json:"callers,omitempty" yaml:"callers"`
}
