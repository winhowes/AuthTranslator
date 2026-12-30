package main

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

var allowlists = struct {
	sync.RWMutex
	m map[string]map[string]CallerConfig
}{m: make(map[string]map[string]CallerConfig)}

func splitPath(p string) []string {
	clean := path.Clean(p)
	if clean == "." {
		return []string{}
	}
	clean = strings.Trim(clean, "/")
	if clean == "" {
		return []string{}
	}
	return strings.Split(clean, "/")
}

func normalizeRule(r *CallRule) {
	r.Segments = splitPath(r.Path)
	methods := make(map[string]RequestConstraint, len(r.Methods))
	for mth, cons := range r.Methods {
		method := strings.TrimSpace(mth)
		if method == "" {
			continue
		}
		methods[strings.ToUpper(method)] = cons
	}
	r.Methods = methods
}

// validateAllowlist ensures callers and rules are unique after capability
// expansion. The ID "" is treated as "*".
func validateAllowlist(name string, callers []CallerConfig) error {
	seenIDs := make(map[string]struct{})
	for ci, c := range callers {
		id := c.ID
		if id == "" {
			id = "*"
		}
		if _, dup := seenIDs[id]; dup {
			return fmt.Errorf("duplicate caller id %q in allowlist %s", id, name)
		}
		seenIDs[id] = struct{}{}

		// Track exact rule duplicates while allowing same route+method
		// combinations with distinct request constraints.
		ruleSeen := make(map[string]map[string][]RequestConstraint)
		for ri, r := range c.Rules {
			if ruleSeen[r.Path] == nil {
				ruleSeen[r.Path] = make(map[string][]RequestConstraint)
			}
			for m, cons := range r.Methods {
				if hasMatchingConstraint(ruleSeen[r.Path][m], cons) {
					return fmt.Errorf("duplicate rule for caller %q path %q method %s (index %d rule %d)", id, r.Path, m, ci, ri)
				}
				ruleSeen[r.Path][m] = append(ruleSeen[r.Path][m], cons)
			}
		}
	}
	return nil
}

func buildAllowlist(name string, callers []CallerConfig) (map[string]CallerConfig, error) {
	name = strings.ToLower(name)
	// Expanding capabilities and normalizing rules must not mutate callers
	// already in use by another policy snapshot.
	callers = slices.Clone(callers)
	for i := range callers {
		callers[i].Rules = slices.Clone(callers[i].Rules)
	}
	callers = integrationplugins.ExpandCapabilities(name, callers)
	if err := validateAllowlist(name, callers); err != nil {
		return nil, err
	}

	m := make(map[string]CallerConfig, len(callers))
	for _, c := range callers {
		for ri := range c.Rules {
			normalizeRule(&c.Rules[ri])
		}
		id := c.ID
		if id == "" {
			id = "*"
		}
		m[id] = c
	}
	return m, nil
}

// SetAllowlist registers the caller allowlist for an integration. It returns an
// error if duplicate caller IDs or rules are detected.
func SetAllowlist(name string, callers []CallerConfig) error {
	m, err := buildAllowlist(name, callers)
	if err != nil {
		return err
	}

	allowlists.Lock()
	allowlists.m[strings.ToLower(name)] = m
	allowlists.Unlock()
	return nil
}

// GetAllowlist retrieves the allowlist for an integration.
func GetAllowlist(name string) []CallerConfig {
	allowlists.RLock()
	m := allowlists.m[strings.ToLower(name)]
	res := make([]CallerConfig, 0, len(m))
	for _, c := range m {
		res = append(res, c)
	}
	allowlists.RUnlock()
	return res
}

// matchPath checks whether the request path matches the pattern. '*' matches a
// single path segment while '**' matches any remaining segments.
func matchPath(pattern, p string) bool {
	return matchSegments(splitPath(pattern), splitPath(p))
}

func matchSegments(pattern, path []string) bool {
	pi, si := 0, 0
	lastDoubleStar := -1
	doubleStarMatch := 0

	for si < len(path) {
		if pi < len(pattern) && pattern[pi] != "**" && (pattern[pi] == "*" || pattern[pi] == path[si]) {
			pi++
			si++
			continue
		}
		if pi < len(pattern) && pattern[pi] == "**" {
			lastDoubleStar = pi
			doubleStarMatch = si
			pi++
			continue
		}
		if lastDoubleStar == -1 {
			return false
		}
		doubleStarMatch++
		si = doubleStarMatch
		pi = lastDoubleStar + 1
	}

	for pi < len(pattern) && pattern[pi] == "**" {
		pi++
	}
	return pi == len(pattern)
}

// validateRequest checks headers and body according to the request constraint.
func validateRequest(r *http.Request, c RequestConstraint) bool {
	ok, _ := validateRequestReason(r, c)
	return ok
}

// validateRequestReason checks headers, query parameters and body according to
// the request constraint. It returns a boolean indicating success and a string
// describing the first failure encountered when the request does not satisfy
// the constraint.
func validateRequestReason(r *http.Request, c RequestConstraint) (bool, string) {
	return (&requestCheck{r: r}).matches(c)
}

// requestCheck lazily decodes a request once, even if it matches many rules.
// Keep this local to the policy check: outgoing plugins may change the body.
type requestCheck struct {
	r         *http.Request
	segments  []string
	query     url.Values
	bodyRead  bool
	bodyError string
	jsonBody  map[string]any
	form      url.Values
}

func (check *requestCheck) path(p string) []string {
	if check.segments == nil {
		check.segments = splitPath(p)
	}
	return check.segments
}

func (check *requestCheck) matches(c RequestConstraint) (bool, string) {
	r := check.r
	for name, wantVals := range c.Headers {
		canon := http.CanonicalHeaderKey(name)
		gotVals, ok := r.Header[canon]
		if !ok {
			return false, "missing header " + canon
		}
		for _, want := range wantVals {
			found := false
			for _, got := range gotVals {
				if got == want {
					found = true
					break
				}
			}
			if !found {
				return false, fmt.Sprintf("missing header %s=%s", canon, want)
			}
		}
	}

	if len(c.Query) > 0 {
		if check.query == nil {
			check.query = r.URL.Query()
		}
		vals := check.query
		for k, wantVals := range c.Query {
			present, ok := vals[k]
			if !ok {
				return false, "missing query param " + k
			}
			for _, want := range wantVals {
				found := false
				for _, got := range present {
					if got == want {
						found = true
						break
					}
				}
				if !found {
					return false, fmt.Sprintf("missing query param %s=%s", k, want)
				}
			}
		}
	}

	if len(c.Body) == 0 {
		return true, ""
	}
	if !check.bodyRead {
		check.bodyRead = true
		check.bodyError = check.parseBody()
	}
	if check.bodyError != "" {
		return false, check.bodyError
	}
	if check.form != nil {
		return matchFormReason(check.form, c.Body)
	}
	return matchBodyMapReason(check.jsonBody, c.Body)
}

func (check *requestCheck) parseBody() string {
	mediaType, _, err := mime.ParseMediaType(check.r.Header.Get("Content-Type"))
	isJSON := mediaType == "application/json" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
	if err != nil || (!isJSON && mediaType != "application/x-www-form-urlencoded") {
		return "unsupported content type for body constraint"
	}
	body, err := authplugins.GetBody(check.r)
	if err != nil {
		return "error reading body"
	}
	if isJSON {
		if err := json.Unmarshal(body, &check.jsonBody); err != nil {
			return "invalid json"
		}
	} else {
		check.form, err = url.ParseQuery(string(body))
		if err != nil {
			return "invalid form encoding"
		}
	}
	return ""
}

func matchForm(vals url.Values, rule map[string]interface{}) bool {
	ok, _ := matchFormReason(vals, rule)
	return ok
}

func matchFormReason(vals url.Values, rule map[string]interface{}) (bool, string) {
	for k, v := range rule {
		present, ok := vals[k]
		if !ok {
			return false, "missing form field " + k
		}
		switch want := v.(type) {
		case string:
			found := false
			for _, got := range present {
				if got == want {
					found = true
					break
				}
			}
			if !found {
				return false, fmt.Sprintf("form field %s=%s not found", k, want)
			}
		case []interface{}:
			for _, elem := range want {
				s, ok := elem.(string)
				if !ok {
					return false, "invalid rule"
				}
				found := false
				for _, got := range present {
					if got == s {
						found = true
						break
					}
				}
				if !found {
					return false, fmt.Sprintf("form field %s=%s not found", k, s)
				}
			}
		default:
			return false, "invalid rule"
		}
	}
	return true, ""
}

func matchQuery(vals url.Values, rule map[string][]string) bool {
	for k, wantVals := range rule {
		present, ok := vals[k]
		if !ok {
			return false
		}
		for _, want := range wantVals {
			found := false
			for _, got := range present {
				if got == want {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

func matchBodyMap(data map[string]interface{}, rule map[string]interface{}) bool {
	return matchValue(data, rule)
}

func matchBodyMapReason(data map[string]interface{}, rule map[string]interface{}) (bool, string) {
	return matchValueReason(data, rule, "")
}

func matchValueReason(data, rule interface{}, path string) (bool, string) {
	switch rv := rule.(type) {
	case map[string]interface{}:
		dm, ok := data.(map[string]interface{})
		if !ok {
			return false, fmt.Sprintf("body field %s not object", path)
		}
		for k, v := range rv {
			dv, ok := dm[k]
			p := k
			if path != "" {
				p = path + "." + k
			}
			if !ok {
				return false, "missing body field " + p
			}
			if ok2, reason := matchValueReason(dv, v, p); !ok2 {
				return false, reason
			}
		}
		return true, ""
	case []interface{}:
		da, ok := data.([]interface{})
		if !ok {
			return false, fmt.Sprintf("body field %s not array", path)
		}
		for _, want := range rv {
			found := false
			for _, elem := range da {
				if ok2, _ := matchValueReason(elem, want, path); ok2 {
					found = true
					break
				}
			}
			if !found {
				return false, fmt.Sprintf("body field %s missing element", path)
			}
		}
		return true, ""
	default:
		if df, ok := toFloat(data); ok {
			if rf, ok2 := toFloat(rv); ok2 {
				if df == rf {
					return true, ""
				}
			}
		}
		if data == rule {
			return true, ""
		}
		return false, fmt.Sprintf("body field %s value mismatch", path)
	}
}

func matchValue(data, rule interface{}) bool {
	ok, _ := matchValueReason(data, rule, "")
	return ok
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

// findConstraint returns the first path and method match, without checking a body.
func findConstraint(i *Integration, callerID, pth, method string) (RequestConstraint, bool) {
	c, ok, _ := findMatchingConstraint(i, callerID, pth, method, nil)
	return c, ok
}

func findMatchingConstraint(i *Integration, callerID, pth, method string, r *http.Request) (RequestConstraint, bool, string) {
	allowlists.RLock()
	callers := allowlists.m[strings.ToLower(i.Name)]
	allowlists.RUnlock()
	return (&requestCheck{r: r}).allowed(i.Name, callers, callerID, pth, method)
}

func (check *requestCheck) allowed(integration string, callers map[string]CallerConfig, callerID, pth, method string) (RequestConstraint, bool, string) {
	// An explicit caller must never fall back to more permissive wildcard rules.
	c, ok := callers[callerID]
	if !ok {
		c, ok = callers["*"]
		if !ok {
			return RequestConstraint{}, false, ""
		}
	}
	if len(c.Capabilities) > 0 {
		c = integrationplugins.ExpandCapabilities(integration, copyAllowlistCallers([]CallerConfig{c}))[0]
		for ri := range c.Rules {
			normalizeRule(&c.Rules[ri])
		}
	}
	segments := check.path(pth)
	method = strings.ToUpper(method)
	firstReason := ""
	for _, rule := range c.Rules {
		cons, ok := rule.Methods[method]
		if !ok || !matchSegments(rule.Segments, segments) {
			continue
		}
		if check.r == nil {
			return cons, true, ""
		}
		if ok, reason := check.matches(cons); ok {
			return cons, true, ""
		} else if firstReason == "" {
			firstReason = reason
		}
	}
	return RequestConstraint{}, false, firstReason
}
