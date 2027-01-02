// Package configfile parses the same strict YAML documents for the CLI and proxy.
package configfile

import (
	"errors"
	"fmt"
	"io"
	"regexp"

	yaml "go.yaml.in/yaml/v4"
)

// A truncated document, an extra YAML document, or a partial read must not
// silently replace a live policy. An empty list is expressed explicitly as [].
const MaxSize = 16 << 20

var yamlLine = regexp.MustCompile(`\bline [0-9]+\b`)

// A YAML type error may quote credentials or other input data.
func documentError(message string, cause error) error {
	if line := yamlLine.FindString(cause.Error()); line != "" {
		message += " at " + line
	}
	return errors.New(message)
}

// Decode accepts one bounded, complete document with known fields.
func Decode(f io.Reader, dest any) error {
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return errors.New("cannot read configuration document")
	}
	if len(data) > MaxSize {
		return errors.New("configuration document exceeds 16 MiB")
	}

	// YAML silently discards null elements when decoding into slices of
	// structs. Inspect the structure before decoding into the strict schema.
	// Load requires exactly one document, including when the input ends
	// in an incomplete second document. Reuse the parsed tree below.
	var doc yaml.Node
	if err := yaml.Load(data, &doc, yaml.WithV3Defaults()); err != nil {
		return documentError("expected one complete YAML document", err)
	}
	if err := validateStructure(&doc, schemaFields, make(map[structureVisit]bool)); err != nil {
		return err
	}

	if err := doc.Load(dest, yaml.WithV3Defaults(), yaml.WithKnownFields()); err != nil {
		return documentError("unknown field or invalid YAML value", err)
	}
	return nil
}

// In a methods, query or headers map, keys are arbitrary names. A header
// called "params" is still a list of strings, even when inherited via YAML
// merge. The same anchor can be referenced in either context.
type fieldScope uint8

const (
	schemaFields fieldScope = iota
	namedFields
	bodyFields
)

type structureVisit struct {
	node  *yaml.Node
	scope fieldScope
}

func fieldName(key *yaml.Node) string {
	if key.Alias != nil {
		key = key.Alias
	}
	if key.ShortTag() == "!!binary" {
		// YAML decodes binary scalars before matching them to Go fields.
		// Invalid encodings fail during the strict load below.
		var decoded string
		_ = key.Load(&decoded, yaml.WithV3Defaults())
		return decoded
	}
	return key.Value
}

func validateStructure(node *yaml.Node, scope fieldScope, checked map[structureVisit]bool) error {
	// Compare names within each source mapping, before YAML applies merge
	// precedence. An explicit field may override an inherited field.
	var names map[string]bool
	if scope == bodyFields && node.Kind == yaml.MappingNode {
		names = make(map[string]bool, len(node.Content)/2)
	}
	for i, child := range node.Content {
		keyPosition := node.Kind == yaml.MappingNode && i%2 == 0
		nested := scope
		if scope == bodyFields {
			if keyPosition && child.ShortTag() != "!!merge" {
				name := fieldName(child)
				if names[name] {
					return fmt.Errorf("duplicate body key at line %d", child.Line)
				}
				names[name] = true
			}
		} else if node.Kind == yaml.MappingNode && !keyPosition {
			key := node.Content[i-1]
			if scope == namedFields {
				// A merge (including a sequence of maps) retains its context.
				if key.ShortTag() != "!!merge" {
					nested = schemaFields
				}
			} else {
				switch fieldName(key) {
				case "methods", "query", "headers", "query_regex", "headers_regex":
					nested = namedFields
				case "params":
					continue
				case "body", "body_regex":
					nested = bodyFields
				}
			}
		}
		// Null is a valid predicate value, never a key or a body block.
		if child.ShortTag() == "!!null" && (scope != bodyFields || keyPosition) {
			return fmt.Errorf("unexpected null at line %d, use an explicit list or object", child.Line)
		}
		// An anchor may come from opaque plugin data. Validate its content
		// once when referenced from a structural field, even for cycles.
		if child.Alias != nil {
			child = child.Alias
			visit := structureVisit{child, nested}
			if checked[visit] {
				continue
			}
			checked[visit] = true
		}
		if err := validateStructure(child, nested, checked); err != nil {
			return err
		}
	}
	return nil
}
