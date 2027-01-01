package configfile

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v4"
)

// Body is a JSON-shaped policy object. Both the proxy and the allowlist
// editor use it so an unrelated edit cannot change a rule's meaning.
type Body map[string]any

// YAML may quote json.Number as a string or remove quotes around a
// numeric-looking string beyond float64 range. Preserve both cases when
// the CLI writes a policy without mutating the caller's maps or slices.
func (b Body) MarshalYAML() (any, error) {
	return yamlBody(map[string]any(b)), nil
}

func yamlBody(value any) any {
	switch v := value.(type) {
	case json.Number:
		return &yaml.Node{Kind: yaml.ScalarNode, Value: string(v)}
	case string:
		if isJSONNumber(v) {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v, Style: yaml.DoubleQuotedStyle}
		}
	case map[string]any:
		m := make(map[string]any, len(v))
		for name, item := range v {
			m[name] = yamlBody(item)
		}
		return m
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = yamlBody(item)
		}
		return items
	}
	return value
}

func isJSONNumber(s string) bool {
	return s != "" && (s[0] == '-' || s[0] >= '0' && s[0] <= '9') &&
		s == strings.TrimSpace(s) && json.Valid([]byte(s))
}

// NumberInRange bounds the cost of exact decimal comparisons on both the
// request and policy sides. The caller has already checked JSON syntax.
func NumberInRange(s string) bool {
	if len(s) > 256 {
		return false
	}
	if pos := strings.IndexAny(s, "eE"); pos != -1 {
		exp, err := strconv.ParseInt(s[pos+1:], 10, 16)
		return err == nil && exp >= -1024 && exp <= 1024
	}
	return true
}

// Use the decoder callback for all recursive loads. This retains the
// document's duplicate-key, alias, merge and expansion checks.
func (b *Body) UnmarshalYAML(load func(any) error) error {
	// A plain null key otherwise disappears from a map[string]any. Use
	// pointers to detect nulls and collisions after YAML decodes keys.
	var entries map[*string]bodyValue
	if err := load(&entries); err != nil {
		return err
	}
	result := make(Body, len(entries))
	for name, item := range entries {
		if name == nil {
			return errors.New("null policy key, quote literal field names")
		}
		if _, exists := result[*name]; exists {
			return errors.New("duplicate policy key")
		}
		result[*name] = item.value
	}
	*b = result
	return nil
}

// The decoder callback preserves YAML's construction checks, while the
// node hook can read the scalar before any numeric conversion. Both share
// one value so inspecting the field needs no extra allocation.
type bodyValue struct {
	kind  yaml.Kind
	value any
}

func (v *bodyValue) UnmarshalYAML(load func(any) error) error {
	if err := load((*bodyField)(v)); err != nil {
		return err
	}
	switch v.kind {
	case yaml.MappingNode:
		var object Body
		if err := load(&object); err != nil {
			return err
		}
		v.value = map[string]any(object)
	case yaml.SequenceNode:
		var elements []*bodyValue
		if err := load(&elements); err != nil {
			return err
		}
		items := make([]any, len(elements))
		for i, item := range elements {
			// Preserve explicit null elements in place.
			if item != nil {
				items[i] = item.value
			}
		}
		v.value = items
	default:
		if v.value == nil {
			return load(&v.value)
		}
	}
	return nil
}

type bodyField bodyValue

func (f *bodyField) UnmarshalYAML(node *yaml.Node) error {
	f.kind = node.Kind
	if node.Kind != yaml.ScalarNode {
		return nil
	}
	s := node.Value
	switch node.ShortTag() {
	case "!!str":
		// A plain JSON number outside the float64 range can be tagged
		// as a string. Quoted and explicitly tagged strings stay strings.
		if node.Style != 0 || !isJSONNumber(s) {
			f.value = s
			return nil
		}
	case "!!timestamp":
		f.value = s
		return nil
	case "!!int":
		if !isJSONNumber(s) {
			return nil // Let YAML decode hexadecimal, octal and binary integers.
		}
	case "!!float":
		if !isJSONNumber(s) {
			s = decimalLiteral(s)
			if !isJSONNumber(s) {
				return errors.New("invalid or non-finite policy number")
			}
		}
	default:
		return nil
	}
	if !NumberInRange(s) {
		return errors.New("policy number out of range")
	}
	f.value = json.Number(s)
	return nil
}

// Convert YAML decimal spellings such as +.5, 1.e2 and 01.20 to JSON
// without passing through float64. Leave invalid literals invalid.
func decimalLiteral(text string) string {
	s := strings.ReplaceAll(text, "_", "")
	sign := ""
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		if s[0] == '-' {
			sign = "-"
		}
		s = s[1:]
	}
	exp := ""
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		s, exp = s[:i], s[i:]
	}
	whole, fraction, _ := strings.Cut(s, ".")
	if whole == "" && fraction == "" {
		return text
	}
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	if fraction != "" {
		fraction = "." + fraction
	}
	return sign + whole + fraction + exp
}
