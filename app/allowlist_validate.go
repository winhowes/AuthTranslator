package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
	"golang.org/x/net/http/httpguts"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// Build an unpublished snapshot. A generator can depend on its parameters
// or return an error. Only publish the actual rules we validated.
func compileAllowlists(entries []AllowlistEntry) (map[string]map[string]CallerConfig, error) {
	result := make(map[string]map[string]CallerConfig, len(entries))
	for i, e := range entries {
		if e.Integration == "" {
			return nil, fmt.Errorf("allowlist entry %d missing integration", i)
		}
		name := endpoint.IntegrationName(e.Integration)
		if name == "" || e.Callers == nil {
			return nil, fmt.Errorf("allowlist entry %d requires a valid integration and a callers list", i)
		}
		if _, dup := result[name]; dup {
			return nil, fmt.Errorf("duplicate integration %s in allowlist", name)
		}
		callers, err := buildAllowlistForReload(name, e.Callers)
		if err != nil {
			return nil, fmt.Errorf("integration %s: %w", name, err)
		}
		result[name] = callers
	}
	return result, nil
}

func buildAllowlist(name string, callers []CallerConfig) (map[string]CallerConfig, error) {
	return compileAllowlist(name, callers, false)
}

// In-memory callers can use zero-value rules and empty method slots.
// Configuration files require explicit empty lists and nonempty names.
func compileAllowlist(name string, callers []CallerConfig, allowEmpty bool) (map[string]CallerConfig, error) {
	compiled := make(map[string]CallerConfig, len(callers))
	for _, c := range callers {
		id := c.ID
		if id == "" {
			id = "*"
		}
		if _, dup := compiled[id]; dup {
			return nil, fmt.Errorf("duplicate caller id %q", id)
		}
		if !allowEmpty && c.Rules == nil && len(c.Capabilities) == 0 {
			return nil, fmt.Errorf("caller %q has no rules or capabilities", id)
		}
		rules, err := compileCaller(name, id, c, allowEmpty)
		if err != nil {
			return nil, err
		}
		compiled[id] = CallerConfig{ID: c.ID, Rules: rules}
	}
	return compiled, nil
}

func compileCaller(name, id string, c CallerConfig, allowEmpty bool) ([]CallRule, error) {
	// An append must not overwrite the input or another live snapshot.
	rules := slices.Clip(c.Rules)
	for _, capability := range c.Capabilities {
		generated, err := integrationplugins.GenerateCapability(name, capability)
		if err != nil {
			return nil, err
		}
		rules = append(rules, generated...)
	}
	return compileRules(id, rules, allowEmpty)
}

// Most routes have just one rule. Only build an index for routes with
// many alternatives, where pairwise comparisons get expensive.
type constraintSet struct {
	small []RequestConstraint
	index map[string][]RequestConstraint
}

func (s *constraintSet) add(c RequestConstraint) bool {
	const linearLimit = 8
	if s.index == nil {
		if len(s.small) < linearLimit {
			if hasMatchingConstraint(s.small, c) {
				return false
			}
			s.small = append(s.small, c)
			return true
		}
		s.index = make(map[string][]RequestConstraint)
		for _, prev := range s.small {
			key := constraintKey(prev)
			s.index[key] = append(s.index[key], prev)
		}
		s.small = nil
	}

	key := constraintKey(c)
	if hasMatchingConstraint(s.index[key], c) {
		return false
	}
	s.index[key] = append(s.index[key], c)
	return true
}

// Canonical JSON groups equal maps and signed zeros. It is only an index:
// exact numbers, Go types and the generated GraphQL flag still participate
// in the equality check. Non-JSON values share a fallback bucket.
func constraintKey(c RequestConstraint) string {
	data, err := json.Marshal(c)
	value := jsontext.Value(data)
	if err != nil || value.Canonicalize() != nil {
		return ""
	}
	return string(value)
}

func hasMatchingConstraint(existing []RequestConstraint, cons RequestConstraint) bool {
	for _, prev := range existing {
		if reflect.DeepEqual(prev, cons) {
			return true
		}
	}
	return false
}

// Validate and normalize both kinds of policy in one pass. The same
// path and method can carry multiple different sets of constraints.
func compileRules(id string, rules []CallRule, allowEmpty bool) ([]CallRule, error) {
	if id != "*" && !authplugins.ValidCallerID(id) {
		return nil, fmt.Errorf("invalid caller ID")
	}
	type route struct{ path, method string }
	seen := make(map[route]constraintSet, len(rules))
	result := make([]CallRule, len(rules))
	for ri, r := range rules {
		if strings.TrimSpace(r.Path) == "" {
			return nil, fmt.Errorf("caller %q rule %d missing path", id, ri)
		}
		if len(r.Methods) == 0 {
			return nil, fmt.Errorf("caller %q rule %d has no methods", id, ri)
		}
		segments := splitPath(r.Path)
		var normPath string
		if len(rules) > 1 {
			normPath = strings.Join(segments, "/")
		}
		methods := make(map[string]RequestConstraint, len(r.Methods))
		for m, cons := range r.Methods {
			trimmed := strings.TrimSpace(m)
			if allowEmpty && trimmed == "" {
				continue
			}
			if !httpguts.ValidHeaderFieldName(trimmed) {
				return nil, fmt.Errorf("caller %q rule %d invalid method %q", id, ri, m)
			}
			if err := validatePolicyHeaders(cons.Headers); err != nil {
				return nil, fmt.Errorf("caller %q rule %d: %w", id, ri, err)
			}
			upper := strings.ToUpper(trimmed)
			if err := cons.Protocol.ValidateMethod(upper); err != nil {
				return nil, fmt.Errorf("caller %q rule %d: %w", id, ri, err)
			}
			key := route{normPath, upper}
			set := seen[key]
			if _, dup := methods[upper]; dup || len(rules) > 1 && !set.add(cons) {
				return nil, fmt.Errorf("duplicate rule for caller %q path %q method %s", id, r.Path, upper)
			}
			methods[upper] = cons
			if len(rules) > 1 {
				seen[key] = set
			}
		}
		result[ri] = CallRule{Path: r.Path, Segments: segments, Methods: methods}
	}
	return result, nil
}

func validatePolicyHeaders(headers map[string][]string) error {
	seen := make(map[string]bool, len(headers))
	for name, values := range headers {
		key := http.CanonicalHeaderKey(name)
		if !httpguts.ValidHeaderFieldName(name) || seen[key] {
			return fmt.Errorf("invalid or duplicate policy header")
		}
		seen[key] = true
		for _, v := range values {
			if !httpguts.ValidHeaderFieldValue(v) {
				return fmt.Errorf("invalid policy header value")
			}
		}
	}
	return nil
}
