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
	"github.com/winhowes/AuthTranslator/internal/endpoint"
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

// SetAllowlist registers the caller allowlist for an integration. It returns an
// error if duplicate caller IDs or rules are detected.
func SetAllowlist(name string, callers []CallerConfig) error {
	name = endpoint.IntegrationName(name)
	if name == "" {
		return fmt.Errorf("invalid integration name")
	}
	m, err := compileAllowlist(name, callers, true)
	if err != nil {
		return err
	}

	for _, caller := range m {
		if err := detachConstraints(caller.Rules); err != nil {
			return err
		}
	}
	allowlists.Lock()
	allowlists.m[name] = m
	allowlists.Unlock()
	return nil
}

// GetAllowlist returns an independent copy of the allowlist for an integration.
func GetAllowlist(name string) []CallerConfig {
	allowlists.RLock()
	m := allowlists.m[endpoint.IntegrationName(name)]
	allowlists.RUnlock()
	res := make([]CallerConfig, 0, len(m))
	for _, c := range m {
		c.Rules = cloneRules(c.Rules)
		res = append(res, c)
	}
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
	return (&requestCheck{r: r}).matches(c, allowMode)
}

// requestCheck lazily decodes a request once, even if it matches many rules.
// Keep this local to the policy check: outgoing plugins may change the body.
type requestCheck struct {
	r               *http.Request
	segments        []string
	escapedSegments []string
	query           url.Values
	queryErr        error
	bodyRead        bool
	bodyError       string
	mediaType       string
	jsonBody        map[string]any
	form            url.Values
}

func (check *requestCheck) path(p string) []string {
	if check.segments == nil {
		check.segments = splitPath(p)
		// Some upstream routers split segments before decoding escaped
		// slashes, others after. Check both interpretations on such paths.
		if check.r != nil && check.r.URL != nil && check.r.URL.RawPath != "" {
			raw := check.r.URL.EscapedPath()
			if strings.Contains(raw, "%2F") || strings.Contains(raw, "%2f") {
				check.escapedSegments = strings.Split(strings.Trim(raw, "/"), "/")
				for i, part := range check.escapedSegments {
					// EscapedPath always produces a valid escape sequence.
					check.escapedSegments[i], _ = url.PathUnescape(part)
				}
			}
		}
	}
	return check.segments
}

func (check *requestCheck) matchesPath(pattern, segments []string, mode constraintMode) bool {
	matched := matchSegments(pattern, segments)
	if check.escapedSegments == nil {
		return matched
	}
	if mode == denyMode {
		return matched || matchSegments(pattern, check.escapedSegments)
	}
	return matched && matchSegments(pattern, check.escapedSegments)
}

func (check *requestCheck) parseQuery() error {
	if check.query == nil {
		check.query, check.queryErr = url.ParseQuery(check.r.URL.RawQuery)
	}
	return check.queryErr
}

type constraintMode uint8

const (
	allowMode constraintMode = iota
	denyMode
)

// A constrained field must contain exactly the requested values for an allow
// rule. For deny rules, extra values cannot cancel a match. Unspecified
// fields are ignored in both modes. An empty list checks only presence.
func (mode constraintMode) valuesMatch(got, want []string) bool {
	if len(want) == 0 {
		return len(got) > 0
	}
	if len(got) < len(want) || mode == allowMode && len(got) != len(want) {
		return false
	}
	if len(want) == 1 {
		return slices.Contains(got, want[0])
	}
	counts := make(map[string]int, len(want))
	for _, v := range want {
		counts[v]++
	}
	missing := len(want)
	for _, v := range got {
		if counts[v] > 0 {
			counts[v]--
			missing--
		}
	}
	return missing == 0
}

// A rejected alternative often precedes a successful rule. Keep the
// field separate until the caller actually needs a diagnostic. Templates
// are static and have at most one placeholder, even for nested JSON.
type constraintMiss struct {
	format string
	field  string
}

func (m constraintMiss) String() string {
	return strings.Replace(m.format, "%s", m.field, 1)
}

func (mode constraintMode) matchQuery(vals url.Values, rule map[string][]string) (bool, constraintMiss) {
	for k, want := range rule {
		present, ok := vals[k]
		if !ok {
			return false, constraintMiss{"missing query param %s", k}
		}
		if !mode.valuesMatch(present, want) {
			return false, constraintMiss{"query param %s value mismatch", k}
		}
	}
	return true, constraintMiss{}
}

func (check *requestCheck) matches(c RequestConstraint, mode constraintMode) (bool, string) {
	ok, miss := check.evaluate(c, mode, true)
	return ok, miss.String()
}

// Only the first failed allowlist alternative needs a full JSON field
// path. The decision always uses the same predicate, with or without it.
func (check *requestCheck) evaluate(c RequestConstraint, mode constraintMode, reportPath bool) (bool, constraintMiss) {
	r := check.r
	if c.Protocol != "" {
		// Select a policy by requested protocol. The full upgrade is still
		// validated by webSocketHandshake before any upstream credentials.
		protocol := integrationplugins.ProtocolHTTP
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			protocol = integrationplugins.ProtocolWebSocket
		}
		if protocol != c.Protocol {
			return false, constraintMiss{format: "protocol mismatch"}
		}
	}
	for name, want := range c.Headers {
		canon := http.CanonicalHeaderKey(name)
		got, ok := r.Header[canon]
		if canon == "Host" {
			got, ok = []string{r.Host}, r.Host != ""
		}
		if !ok {
			return false, constraintMiss{"missing header %s", canon}
		}
		if !mode.valuesMatch(got, want) {
			return false, constraintMiss{"header %s value mismatch", canon}
		}
	}
	if len(c.Query) > 0 {
		// A failed parse can return partial results. Never use those for
		// authorization, including subsequent rules on the same request.
		if check.parseQuery() != nil {
			return mode == denyMode, constraintMiss{format: "invalid query encoding"}
		}
		if ok, reason := mode.matchQuery(check.query, c.Query); !ok {
			return false, reason
		}
	}

	if len(c.Body) == 0 {
		return true, constraintMiss{}
	}
	if !check.bodyRead {
		check.bodyRead = true
		check.bodyError = check.parseBody()
	}
	if check.bodyError != "" {
		return mode == denyMode, constraintMiss{format: check.bodyError}
	}
	if c.GraphQL && !check.graphQLRequest() {
		return false, constraintMiss{format: "invalid GraphQL request"}
	}
	if check.form != nil {
		return mode.matchForm(check.form, c.Body)
	}
	miss := objectMismatch(check.jsonBody, c.Body, reportPath)
	return miss.format == "", miss
}

func (check *requestCheck) parseBody() string {
	if len(check.r.Header.Values("Content-Type")) != 1 {
		return "unsupported content type for body constraint"
	}
	mediaType, params, err := mime.ParseMediaType(check.r.Header.Get("Content-Type"))
	isJSON := mediaType == "application/json" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
	if err != nil || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") || (!isJSON && mediaType != "application/x-www-form-urlencoded") {
		return "unsupported content type for body constraint"
	}
	check.mediaType = mediaType
	body, err := authplugins.DecodedBody(check.r)
	if err != nil {
		return "error reading body"
	}
	if isJSON {
		var ok bool
		check.jsonBody, ok = decodePolicyBody(body)
		if !ok {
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

// The generated body constraint checks the exact query and operationName.
// Exclude other ways to select a document or supply extra operations.
func (check *requestCheck) graphQLRequest() bool {
	if check.mediaType != "application/json" || check.r.URL.RawQuery != "" || check.r.Method != http.MethodPost {
		return false
	}
	for key, value := range check.jsonBody {
		switch key {
		case "query", "operationName":
		case "variables":
			if _, ok := value.(map[string]any); !ok && value != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func formValues(v any) ([]string, bool) {
	switch want := v.(type) {
	case string:
		return []string{want}, true
	case []any:
		values := make([]string, 0, len(want))
		for _, elem := range want {
			s, ok := elem.(string)
			if !ok {
				return nil, false
			}
			values = append(values, s)
		}
		return values, true
	default:
		return nil, false
	}
}

func (mode constraintMode) matchFormReason(vals url.Values, rule map[string]interface{}) (bool, string) {
	ok, miss := mode.matchForm(vals, rule)
	return ok, miss.String()
}

func (mode constraintMode) matchForm(vals url.Values, rule map[string]any) (bool, constraintMiss) {
	for k, v := range rule {
		present, ok := vals[k]
		if !ok {
			return false, constraintMiss{"missing form field %s", k}
		}
		values, ok := formValues(v)
		if !ok {
			// JSON-only predicates cannot be checked against form data.
			// For a deny rule, treat this field conservatively and keep
			// checking the other fields, independent of map iteration order.
			if mode == denyMode {
				continue
			}
			return false, constraintMiss{format: "invalid rule"}
		}
		if !mode.valuesMatch(present, values) {
			return false, constraintMiss{"form field %s value mismatch", k}
		}
	}
	return true, constraintMiss{}
}

func matchBodyMap(data map[string]interface{}, rule map[string]interface{}) bool {
	return matchValue(data, rule)
}

func matchBodyMapReason(data map[string]interface{}, rule map[string]interface{}) (bool, string) {
	return matchValueReason(data, rule, "")
}

func matchValueReason(data, rule any, path string) (bool, string) {
	miss := valueMismatch(data, rule, true)
	if miss.format == "" {
		return true, ""
	}
	if path != "" && miss.field != "" {
		path += "."
	}
	miss.field = path + miss.field
	return false, miss.String()
}

func matchValue(data, rule any) bool {
	return valueMismatch(data, rule, false).format == ""
}

// Use a typed entry point so a configuration body and an ordinary
// JSON object are checked identically, including at the root.
func objectMismatch(data, rule map[string]any, reportPath bool) constraintMiss {
	for k, v := range rule {
		dv, ok := data[k]
		if !ok {
			return constraintMiss{"missing body field %s", k}
		}
		if miss := valueMismatch(dv, v, reportPath); miss.format != "" {
			if reportPath && miss.field != "" {
				k += "." + miss.field
			}
			miss.field = k
			return miss
		}
	}
	return constraintMiss{}
}

// Array candidates need no diagnostics. A match can follow thousands
// of nonmatches, so leave their nested paths unassembled.
func valueMismatch(data, rule any, reportPath bool) constraintMiss {
	switch rv := rule.(type) {
	case map[string]any:
		dm, ok := data.(map[string]any)
		if !ok {
			return constraintMiss{format: "body field %s not object"}
		}
		return objectMismatch(dm, rv, reportPath)
	case []any:
		da, ok := data.([]any)
		if !ok {
			return constraintMiss{format: "body field %s not array"}
		}
		for _, want := range rv {
			// Format a numeric rule once for the entire candidate scan.
			if text, ok := numericText(want); ok {
				want = json.Number(text)
			}
			if !slices.ContainsFunc(da, func(elem any) bool { return matchValue(elem, want) }) {
				return constraintMiss{format: "body field %s missing element"}
			}
		}
	default:
		if !numericEqual(data, rule) && data != rule {
			return constraintMiss{format: "body field %s value mismatch"}
		}
	}
	return constraintMiss{}
}

// findConstraint returns the first path and method match, without checking a body.
func findConstraint(i *Integration, callerID, pth, method string) (RequestConstraint, bool) {
	c, ok, _ := findMatchingConstraint(i, callerID, pth, method, nil)
	return c, ok
}

func findMatchingConstraint(i *Integration, callerID, pth, method string, r *http.Request) (RequestConstraint, bool, string) {
	allowlists.RLock()
	callers := allowlists.m[endpoint.IntegrationName(i.Name)]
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
		// Callers directly installed by an embedding application may
		// still contain capabilities. Apply the same checks here.
		id := c.ID
		if id == "" {
			id = "*"
		}
		rules, err := compileCaller(integration, id, c, true)
		if err != nil {
			return RequestConstraint{}, false, "invalid capability"
		}
		c.Rules = rules
	}
	segments := check.path(pth)
	method = strings.ToUpper(method)
	var first constraintMiss
	for _, rule := range c.Rules {
		cons, ok := rule.Methods[method]
		if !ok || !check.matchesPath(rule.Segments, segments, allowMode) {
			continue
		}
		if check.r == nil {
			return cons, true, ""
		}
		if ok, miss := check.evaluate(cons, allowMode, first.format == ""); ok {
			return cons, true, ""
		} else if first.format == "" {
			first = miss
		}
	}
	return RequestConstraint{}, false, first.String()
}
