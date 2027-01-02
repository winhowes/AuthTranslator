package integrationplugins

import (
	"errors"
	"net/http"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// Pattern selects a whole path or caller ID with a Go regular expression.
type Pattern = configfile.Pattern

// FieldValues contains the exact values required for each named field.
type FieldValues = configfile.FieldValues

// CallRule ties a path pattern to method-specific constraints.
type CallRule struct {
	Path      string                       `json:"path,omitempty" yaml:"path,omitempty"`
	PathRegex Pattern                      `json:"path_regex,omitempty" yaml:"path_regex,omitempty"`
	Methods   map[string]RequestConstraint `json:"methods" yaml:"methods,omitempty"`
	Segments  []string                     `json:"-" yaml:"-"`
}

// RequestProtocol distinguishes HTTP requests from WebSocket upgrades
// on a shared route. An omitted protocol matches both.
type RequestProtocol string

const (
	ProtocolHTTP      RequestProtocol = "http"
	ProtocolWebSocket RequestProtocol = "websocket"
)

func (p RequestProtocol) validateName() error {
	if p != ProtocolHTTP && p != ProtocolWebSocket {
		return errors.New("protocol must be http or websocket")
	}
	return nil
}

func (p *RequestProtocol) UnmarshalText(text []byte) error {
	protocol := RequestProtocol(text)
	if err := protocol.validateName(); err != nil {
		return err
	}
	*p = protocol
	return nil
}

// ValidateMethod also covers rules constructed directly by generators.
func (p RequestProtocol) ValidateMethod(method string) error {
	if p == "" {
		return nil
	}
	if p == ProtocolWebSocket && method != http.MethodGet {
		return errors.New("websocket requires GET")
	}
	return p.validateName()
}

// RequestConstraint lists the conditions on one method of a rule.
type RequestConstraint struct {
	Protocol     RequestProtocol   `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	Headers      FieldValues       `json:"headers" yaml:"headers,omitempty"`
	Query        FieldValues       `json:"query" yaml:"query,omitempty"`
	Body         configfile.Body   `json:"body" yaml:"body,omitempty"`
	HeadersRegex map[string]string `json:"headers_regex,omitempty" yaml:"headers_regex,omitempty"`
	QueryRegex   map[string]string `json:"query_regex,omitempty" yaml:"query_regex,omitempty"`
	BodyRegex    configfile.Body   `json:"body_regex,omitempty" yaml:"body_regex,omitempty"`
	// GraphQL is set by generated rules that pin a single JSON operation.
	GraphQL bool `json:"-" yaml:"-"`
}

type CallerConfig struct {
	ID           string             `json:"id,omitempty" yaml:"id,omitempty"`
	IDRegex      Pattern            `json:"id_regex,omitempty" yaml:"id_regex,omitempty"`
	Capabilities []CapabilityConfig `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	Rules        []CallRule         `json:"rules" yaml:"rules,omitempty"`
}
