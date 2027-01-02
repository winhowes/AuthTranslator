package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"golang.org/x/net/http/httpguts"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// Common expressions are shared within a policy. The cache only lives for
// the duration of compilation, so replaced policies can be collected.
type patternCache map[string]*regexp.Regexp

func (cache patternCache) compile(expr string) (*regexp.Regexp, error) {
	if re := cache[expr]; re != nil {
		return re, nil
	}
	re, err := configfile.CompilePattern(expr)
	if err != nil {
		// Syntax errors can include the entire configured value.
		return nil, errors.New("invalid regular expression")
	}
	cache[expr] = re
	return re, nil
}

type compiledConstraint struct {
	Protocol       integrationplugins.RequestProtocol
	Body           map[string]any
	GraphQL        bool
	headers, query []fieldCheck
	bodyPatterns   map[string]any
}

func (cache patternCache) constraint(c RequestConstraint) (*compiledConstraint, error) {
	// Empty method constraints are common, especially for capabilities
	// granting several methods. They need no predicate at request time.
	if c.Protocol == "" && len(c.Headers) == 0 && len(c.HeadersRegex) == 0 &&
		len(c.Query) == 0 && len(c.QueryRegex) == 0 && len(c.Body) == 0 && len(c.BodyRegex) == 0 {
		return nil, nil
	}
	out := &compiledConstraint{Protocol: c.Protocol, Body: c.Body, GraphQL: c.GraphQL}
	var err error
	out.headers, err = cache.fields(c.Headers, c.HeadersRegex, true)
	if err != nil {
		return out, fmt.Errorf("headers_regex: %w", err)
	}
	out.query, err = cache.fields(c.Query, c.QueryRegex, false)
	if err != nil {
		return out, fmt.Errorf("query_regex: %w", err)
	}
	if len(c.BodyRegex) != 0 {
		out.bodyPatterns, err = cache.body(c.BodyRegex)
		if err != nil {
			return out, fmt.Errorf("body_regex: %w", err)
		}
	}
	return out, nil
}

// Canonicalize header names once, and give both literal and pattern fields
// a linear, allocation-free traversal on the request path.
type fieldCheck struct {
	name    string
	values  []string
	pattern *regexp.Regexp
}

func (cache patternCache) fields(literal map[string][]string, patterns map[string]string, headers bool) ([]fieldCheck, error) {
	fields := make([]fieldCheck, 0, len(literal)+len(patterns))
	for name, values := range literal {
		if headers {
			name = http.CanonicalHeaderKey(name)
		}
		fields = append(fields, fieldCheck{name: name, values: values})
	}
	seen := make(map[string]bool, len(patterns))
	for name, expr := range patterns {
		if headers {
			name = http.CanonicalHeaderKey(name)
			if !httpguts.ValidHeaderFieldName(name) || seen[name] {
				return nil, errors.New("invalid or duplicate policy header")
			}
			seen[name] = true
		}
		re, err := cache.compile(expr)
		if err != nil {
			return nil, err
		}
		fields = append(fields, fieldCheck{name: name, pattern: re})
	}
	return fields, nil
}

func (f fieldCheck) matches(values []string, mode constraintMode) bool {
	if f.pattern != nil {
		return mode.patternMatches(values, f.pattern)
	}
	return mode.valuesMatch(values, f.values)
}

// Every supplied value must be allowed. A single denied value is enough
// to block a request, even if the same name also carries benign values.
func (mode constraintMode) patternMatches(values []string, re *regexp.Regexp) bool {
	for _, value := range values {
		match := re.MatchString(value)
		if mode == allowMode && !match || mode == denyMode && match {
			return match
		}
	}
	return mode == allowMode && len(values) != 0
}

// Compile string leaves in a separate tree, keeping exact values beside
// patterns so one array element must satisfy the entire object. The original
// text remains available to the editor, getters and duplicate-rule checks.
func (cache patternCache) body(obj map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(obj))
	for name, value := range obj {
		compiled, err := cache.bodyValue(value)
		if err != nil {
			return nil, err
		}
		out[name] = compiled
	}
	return out, nil
}

func (cache patternCache) bodyValue(v any) (any, error) {
	switch item := v.(type) {
	case string:
		return cache.compile(item)
	case map[string]any:
		return cache.body(item)
	case []any:
		out := make([]any, len(item))
		for i, elem := range item {
			compiled, err := cache.bodyValue(elem)
			if err != nil {
				return nil, err
			}
			out[i] = compiled
		}
		return out, nil
	case bool, nil:
		return item, nil
	default:
		if number, ok := numericText(item); ok {
			return json.Number(number), nil
		}
		return nil, errors.New("expected a JSON value")
	}
}
