// Package configfile parses the same strict YAML documents for the CLI and proxy.
package configfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"

	yaml "go.yaml.in/yaml/v3"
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
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return documentError("missing or malformed YAML document", err)
	}
	if err := dec.Decode(&yaml.Node{}); err != io.EOF {
		return errors.New("expected exactly one YAML document")
	}
	if err := validateStructure(&doc, make(map[*yaml.Node]bool)); err != nil {
		return err
	}

	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dest); err != nil {
		return documentError("unknown field or invalid YAML value", err)
	}
	return nil
}

// Plugin parameters and body constraints are application data. They can
// deliberately contain nulls. Configuration structure must be explicit.
func validateStructure(node *yaml.Node, checked map[*yaml.Node]bool) error {
	for i, child := range node.Content {
		if node.Kind == yaml.MappingNode && i%2 == 1 {
			switch node.Content[i-1].Value {
			case "params", "body":
				continue
			}
		}
		if child.ShortTag() == "!!null" {
			return fmt.Errorf("unexpected null at line %d, use an explicit list or object", child.Line)
		}
		// An anchor may come from opaque plugin data. Validate its content
		// once when referenced from a structural field, even for cycles.
		if child.Alias != nil {
			child = child.Alias
			if checked[child] {
				continue
			}
			checked[child] = true
		}
		if err := validateStructure(child, checked); err != nil {
			return err
		}
	}
	return nil
}
