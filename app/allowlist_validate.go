package main

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

// Build an unpublished snapshot. A generator can depend on its parameters
// or return an error. Only publish the actual rules we validated.
func compileAllowlists(entries []AllowlistEntry) (map[string]map[string]CallerConfig, error) {
	result := make(map[string]map[string]CallerConfig, len(entries))
	for i, e := range entries {
		name := strings.ToLower(e.Integration)
		if name == "" {
			return nil, fmt.Errorf("allowlist entry %d missing integration", i)
		}
		if !nameRegexp.MatchString(name) || e.Callers == nil {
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
		generated, err := generateCapability(name, capability)
		if err != nil {
			return nil, err
		}
		rules = append(rules, generated...)
	}
	return compileRules(id, rules, allowEmpty)
}

func generateCapability(integration string, cap integrationplugins.CapabilityConfig) ([]CallRule, error) {
	spec, ok := integrationplugins.CapabilitiesFor(integration)[cap.Name]
	if !ok {
		// Check for globally registered capabilities such as
		// DangerouslyAllowFullAccess.
		spec, ok = integrationplugins.CapabilitiesFor(integrationplugins.GlobalIntegration)[cap.Name]
		if !ok {
			return nil, fmt.Errorf("unknown capability %s", cap.Name)
		}
	}
	for p := range cap.Params {
		if !slices.Contains(spec.Params, p) {
			return nil, fmt.Errorf("unknown param %s for capability %s", p, cap.Name)
		}
	}
	if spec.Generate == nil {
		return nil, fmt.Errorf("capability %s has no rule generator", cap.Name)
	}
	rules, err := spec.Generate(cap.Params)
	if err != nil {
		return nil, fmt.Errorf("invalid params for capability %s: %v", cap.Name, err)
	}
	return rules, nil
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
	seen := make(map[route][]RequestConstraint)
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
			key := route{normPath, upper}
			if _, dup := methods[upper]; dup || len(rules) > 1 && hasMatchingConstraint(seen[key], cons) {
				return nil, fmt.Errorf("duplicate rule for caller %q path %q method %s", id, r.Path, upper)
			}
			methods[upper] = cons
			if len(rules) > 1 {
				seen[key] = append(seen[key], cons)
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
