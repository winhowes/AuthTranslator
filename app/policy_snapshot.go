package main

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"

	jsonv2 "github.com/go-json-experiment/json"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// Go 1.26 treats json.Number as a string in v2. Keep exact literals on both
// toolchains while rejecting malformed Unicode in Go-supplied policies.
var policyNumbers = jsonv2.WithMarshalers(jsonv2.MarshalFunc(func(n json.Number) ([]byte, error) {
	return json.Marshal(n)
}))

// compileRules already owns the method maps and path segments. Detach the
// remaining values at the in-memory API boundary, outside the policy locks.
// JSON round-tripping also normalizes typed Go slices and maps to the same
// shapes the matcher uses for file policies, without rounding large integers.
func detachConstraints(rules []CallRule) error {
	for _, r := range rules {
		for method, c := range r.Methods {
			c = cloneFields(c)
			for _, body := range []*configfile.Body{&c.Body, &c.BodyRegex} {
				if *body == nil {
					continue
				}
				raw, err := jsonv2.Marshal(*body, policyNumbers)
				if err != nil {
					return errors.New("policy body must be a JSON object")
				}
				var ok bool
				if *body, ok = decodePolicyBody(raw); !ok {
					return errors.New("policy body exceeds JSON limits")
				}
			}
			r.Methods[method] = c
		}
	}
	return nil
}

// Headers and query parameters both use map[string][]string.
// Header.Clone copies the value slices and preserves key spelling.
func cloneFields(c RequestConstraint) RequestConstraint {
	c.Headers = configfile.FieldValues(http.Header(c.Headers).Clone())
	c.Query = configfile.FieldValues(http.Header(c.Query).Clone())
	c.HeadersRegex = maps.Clone(c.HeadersRegex)
	c.QueryRegex = maps.Clone(c.QueryRegex)
	return c
}

// Published rules are immutable. Copy the JSON tree directly so reads retain
// native numbers from generators as well as exact literals from files.
func cloneRules(rules []CallRule) []CallRule {
	out := slices.Clone(rules)
	for i, r := range out {
		out[i].Segments = slices.Clone(r.Segments)
		out[i].Methods = maps.Clone(r.Methods)
		for method, c := range r.Methods {
			c = cloneFields(c)
			c.Body = cloneBodyObject(c.Body)
			c.BodyRegex = cloneBodyObject(c.BodyRegex)
			out[i].Methods[method] = c
		}
	}
	return out
}

func cloneBodyObject(obj map[string]any) map[string]any {
	m := maps.Clone(obj)
	for key, item := range obj {
		m[key] = cloneBodyValue(item)
	}
	return m
}

func cloneBodyValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneBodyObject(v)
	case []any:
		a := slices.Clone(v)
		for i, item := range v {
			a[i] = cloneBodyValue(item)
		}
		return a
	default:
		return value
	}
}
