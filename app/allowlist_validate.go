package main

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"golang.org/x/net/http/httpguts"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

// validateAllowlistEntries checks for duplicate integrations, well formatted
// rules and capabilities and validates capability parameters.
func validateAllowlistEntries(entries []AllowlistEntry) error {
	seen := make(map[string]struct{})
	for i, e := range entries {
		name := strings.ToLower(e.Integration)
		if name == "" {
			return fmt.Errorf("allowlist entry %d missing integration", i)
		}
		if !nameRegexp.MatchString(name) || e.Callers == nil {
			return fmt.Errorf("allowlist entry %d requires a valid integration and a callers list", i)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate integration %s in allowlist", name)
		}
		seen[name] = struct{}{}
		if err := validateAllowlistEntry(name, e.Callers); err != nil {
			return fmt.Errorf("integration %s: %w", name, err)
		}
	}
	return nil
}

func validateAllowlistEntry(name string, callers []CallerConfig) error {
	seenIDs := make(map[string]struct{})
	for _, c := range callers {
		id := c.ID
		if id == "" {
			id = "*"
		}
		if _, dup := seenIDs[id]; dup {
			return fmt.Errorf("duplicate caller id %q", id)
		}
		seenIDs[id] = struct{}{}
		if c.Rules == nil && len(c.Capabilities) == 0 {
			return fmt.Errorf("caller %q has no rules or capabilities", id)
		}
		for _, cap := range c.Capabilities {
			if err := validateCapability(name, cap); err != nil {
				return err
			}
		}
		if err := validatePolicyRules(id, c.Rules); err != nil {
			return err
		}
	}
	copyCallers := copyAllowlistCallers(callers)
	expanded := integrationplugins.ExpandCapabilities(name, copyCallers)
	return validateAllowlist(name, expanded)
}

func copyAllowlistCallers(callers []CallerConfig) []CallerConfig {
	copyCallers := make([]CallerConfig, len(callers))
	for i, c := range callers {
		rules := append([]CallRule(nil), c.Rules...)
		for ri := range rules {
			methods := make(map[string]RequestConstraint, len(rules[ri].Methods))
			for m, cons := range rules[ri].Methods {
				trimmed := strings.TrimSpace(m)
				if trimmed == "" {
					continue
				}
				methods[strings.ToUpper(trimmed)] = cons
			}
			rules[ri].Methods = methods
		}
		copyCallers[i] = CallerConfig{
			ID:           c.ID,
			Rules:        rules,
			Capabilities: append([]integrationplugins.CapabilityConfig(nil), c.Capabilities...),
		}
	}
	return copyCallers
}

func validateCapability(integration string, cap integrationplugins.CapabilityConfig) error {
	spec, ok := integrationplugins.CapabilitiesFor(integration)[cap.Name]
	if !ok {
		// Check for globally registered capabilities such as
		// DangerouslyAllowFullAccess.
		spec, ok = integrationplugins.CapabilitiesFor(integrationplugins.GlobalIntegration)[cap.Name]
		if !ok {
			return fmt.Errorf("unknown capability %s", cap.Name)
		}
	}
	for p := range cap.Params {
		valid := false
		for _, want := range spec.Params {
			if p == want {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("unknown param %s for capability %s", p, cap.Name)
		}
	}
	if spec.Generate == nil {
		return fmt.Errorf("capability %s has no rule generator", cap.Name)
	}
	if _, err := spec.Generate(cap.Params); err != nil {
		return fmt.Errorf("invalid params for capability %s: %v", cap.Name, err)
	}
	return nil
}

func hasMatchingConstraint(existing []RequestConstraint, cons RequestConstraint) bool {
	for _, prev := range existing {
		if reflect.DeepEqual(prev, cons) {
			return true
		}
	}
	return false
}

// Apply the same syntax checks to both policy files before replacing active rules.
func validatePolicyRules(id string, rules []CallRule) error {
	if id != "*" && !authplugins.ValidCallerID(id) {
		return fmt.Errorf("invalid caller ID")
	}
	ruleSeen := make(map[string]map[string][]RequestConstraint)
	for ri, r := range rules {
		if strings.TrimSpace(r.Path) == "" {
			return fmt.Errorf("caller %q rule %d missing path", id, ri)
		}
		if len(r.Methods) == 0 {
			return fmt.Errorf("caller %q rule %d has no methods", id, ri)
		}
		normPath := strings.Join(splitPath(r.Path), "/")
		if ruleSeen[normPath] == nil {
			ruleSeen[normPath] = make(map[string][]RequestConstraint)
		}
		methods := make(map[string]bool, len(r.Methods))
		for m, cons := range r.Methods {
			trimmed := strings.TrimSpace(m)
			if !httpguts.ValidHeaderFieldName(trimmed) {
				return fmt.Errorf("caller %q rule %d invalid method %q", id, ri, m)
			}
			if err := validatePolicyHeaders(cons.Headers); err != nil {
				return fmt.Errorf("caller %q rule %d: %w", id, ri, err)
			}
			upper := strings.ToUpper(trimmed)
			if methods[upper] || hasMatchingConstraint(ruleSeen[normPath][upper], cons) {
				return fmt.Errorf("duplicate rule for caller %q path %q method %s", id, r.Path, upper)
			}
			methods[upper] = true
			ruleSeen[normPath][upper] = append(ruleSeen[normPath][upper], cons)
		}
	}
	return nil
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
