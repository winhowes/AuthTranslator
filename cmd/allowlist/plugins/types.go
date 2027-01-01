package plugins

import "github.com/winhowes/AuthTranslator/internal/configfile"

// CallerConfig mirrors the server structure for CLI use.
type CallerConfig struct {
	ID           string             `json:"id" yaml:"id"`
	Capabilities []CapabilityConfig `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Rules        Rules              `json:"rules,omitempty" yaml:"rules,omitempty"`
}

type CapabilityConfig struct {
	Name   string                 `json:"name" yaml:"name"`
	Params map[string]interface{} `json:"params" yaml:"params,omitempty"`
}

// Rules distinguishes an absent field from an explicit empty list. An
// empty list denies this caller without falling back to wildcard permissions.
type Rules []CallRule

func (r Rules) IsZero() bool { return r == nil }

type CallRule struct {
	Path    string                       `json:"path" yaml:"path"`
	Methods map[string]RequestConstraint `json:"methods,omitempty" yaml:"methods,omitempty"`
}

type RequestConstraint struct {
	Headers map[string][]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	Query   map[string][]string `json:"query,omitempty" yaml:"query,omitempty"`
	Body    configfile.Body     `json:"body,omitempty" yaml:"body,omitempty"`
}

type AllowlistEntry struct {
	Integration string         `json:"integration" yaml:"integration"`
	Callers     []CallerConfig `json:"callers,omitempty" yaml:"callers"`
}
