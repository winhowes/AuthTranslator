package authplugins

import (
	"errors"
	"strings"
)

// CallerClaims selects the workload or user represented by a verified
// token. It applies the same requirements to JWT and introspection replies.
type CallerClaims struct {
	CallerClaim    string            `json:"caller_claim"`
	RequiredClaims map[string]string `json:"required_claims"`
	RequiredScopes []string          `json:"required_scopes"`
	ScopeClaim     string            `json:"scope_claim"`
	scopeIndex     map[string]int
}

// PrepareClaims validates options and indexes configured scopes once.
func (c *CallerClaims) PrepareClaims(params map[string]any) error {
	if HasParam(params, "caller_claim") && strings.TrimSpace(c.CallerClaim) == "" {
		return errors.New("caller_claim requires a claim name")
	}
	for name, value := range c.RequiredClaims {
		if strings.TrimSpace(name) == "" || value == "" {
			return errors.New("required_claims needs nonempty names and string values")
		}
	}
	if HasParam(params, "scope_claim") && (strings.TrimSpace(c.ScopeClaim) == "" || len(c.RequiredScopes) == 0) {
		return errors.New("set a scope_claim name and required_scopes together")
	}
	if len(c.RequiredScopes) == 0 {
		return nil
	}
	if c.ScopeClaim == "" {
		c.ScopeClaim = "scope"
	}
	c.scopeIndex = make(map[string]int, len(c.RequiredScopes))
	for _, scope := range c.RequiredScopes {
		if !ValidScope(scope) {
			return errors.New("invalid required scope")
		}
		if _, exists := c.scopeIndex[scope]; !exists {
			c.scopeIndex[scope] = len(c.scopeIndex)
		}
	}
	return nil
}

// CheckCaller returns the selected caller after every configured constraint has
// passed. An explicit caller_claim is mandatory even if sub is available.
func (c *CallerClaims) CheckCaller(claims map[string]any) (string, bool) {
	for name, want := range c.RequiredClaims {
		if claims[name] != want {
			return "", false
		}
	}
	if len(c.scopeIndex) > 0 && !c.hasScopes(claims[c.ScopeClaim]) {
		return "", false
	}
	name := c.CallerClaim
	if name == "" {
		name = "sub"
	}
	raw, present := claims[name]
	if !present && c.CallerClaim == "" {
		return "", true
	}
	id, ok := raw.(string)
	if !ok || !ValidCallerID(id) {
		return "", false
	}
	return id, true
}

// ValidScope checks one OAuth scope-token (RFC 6749 section 3.3).
func ValidScope(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '!' || ch > '~' || ch == '"' || ch == '\\' {
			return false
		}
	}
	return true
}

// Check one configured claim. Duplicates only count once. Storage is
// proportional to the requirements, independent of the number of grants.
func (c *CallerClaims) hasScopes(value any) bool {
	remaining := len(c.scopeIndex)
	seen := make([]bool, remaining)
	count := func(granted string) {
		if index, required := c.scopeIndex[granted]; required && !seen[index] {
			seen[index] = true
			remaining--
		}
	}
	switch scopes := value.(type) {
	case string:
		for scopes != "" {
			var granted string
			granted, scopes, _ = strings.Cut(scopes, " ")
			count(granted)
			if remaining == 0 {
				return true
			}
		}
	case []any:
		for _, entry := range scopes {
			scope, ok := entry.(string)
			if !ok || !ValidScope(scope) {
				return false
			}
			count(scope)
		}
	}
	return remaining == 0
}
