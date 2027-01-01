package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math"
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

func (mode constraintMode) matchQuery(vals url.Values, rule map[string][]string) (bool, string) {
	for k, want := range rule {
		present, ok := vals[k]
		if !ok {
			return false, "missing query param " + k
		}
		if !mode.valuesMatch(present, want) {
			return false, "query param " + k + " value mismatch"
		}
	}
	return true, ""
}

func (check *requestCheck) matches(c RequestConstraint, mode constraintMode) (bool, string) {
	r := check.r
	for name, want := range c.Headers {
		canon := http.CanonicalHeaderKey(name)
		got, ok := r.Header[canon]
		if canon == "Host" {
			got, ok = []string{r.Host}, r.Host != ""
		}
		if !ok {
			return false, "missing header " + canon
		}
		if !mode.valuesMatch(got, want) {
			return false, "header " + canon + " value mismatch"
		}
	}
	if len(c.Query) > 0 {
		// A failed parse can return partial results. Never use those for
		// authorization, including subsequent rules on the same request.
		if check.parseQuery() != nil {
			return mode == denyMode, "invalid query encoding"
		}
		if ok, reason := mode.matchQuery(check.query, c.Query); !ok {
			return false, reason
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
		return mode == denyMode, check.bodyError
	}
	if c.GraphQL && !check.graphQLRequest() {
		return false, "invalid GraphQL request"
	}
	if check.form != nil {
		return mode.matchFormReason(check.form, c.Body)
	}
	return matchBodyMapReason(check.jsonBody, c.Body)
}

func (check *requestCheck) parseBody() string {
	if len(check.r.Header.Values("Content-Type")) != 1 {
		return "unsupported content type for body constraint"
	}
	encoding := authplugins.BodyEncoding(check.r.Header)
	if encoding == "" {
		return "unsupported body encoding"
	}
	mediaType, params, err := mime.ParseMediaType(check.r.Header.Get("Content-Type"))
	isJSON := mediaType == "application/json" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
	if err != nil || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") || (!isJSON && mediaType != "application/x-www-form-urlencoded") {
		return "unsupported content type for body constraint"
	}
	check.mediaType = mediaType
	body, err := authplugins.GetBody(check.r)
	if err != nil {
		return "error reading body"
	}
	if encoding == "gzip" {
		var ok bool
		body, ok = decodeGzipBody(body)
		if !ok {
			return "invalid or oversized gzip body"
		}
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

// Inspect one complete member while retaining the wire bytes for signatures
// and forwarding. Upstreams differ on whether to read subsequent members.
// Require EOF (including the checksum) and reject any trailing input.
func decodeGzipBody(wire []byte) ([]byte, bool) {
	src := bytes.NewReader(wire)
	z, err := gzip.NewReader(src)
	if err != nil {
		return nil, false
	}
	defer z.Close()
	z.Multistream(false)
	var reader io.Reader = z
	limit := authplugins.MaxBodySize
	if limit > 0 && limit < math.MaxInt64 {
		reader = io.LimitReader(z, limit+1)
	}
	data, err := io.ReadAll(reader)
	return data, err == nil && src.Len() == 0 && (limit <= 0 || int64(len(data)) <= limit)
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
	for k, v := range rule {
		present, ok := vals[k]
		if !ok {
			return false, "missing form field " + k
		}
		values, ok := formValues(v)
		if !ok {
			// JSON-only predicates cannot be checked against form data.
			// For a deny rule, treat this field conservatively and keep
			// checking the other fields, independent of map iteration order.
			if mode == denyMode {
				continue
			}
			return false, "invalid rule"
		}
		if !mode.valuesMatch(present, values) {
			return false, "form field " + k + " value mismatch"
		}
	}
	return true, ""
}

func matchBodyMap(data map[string]interface{}, rule map[string]interface{}) bool {
	return matchValue(data, rule)
}

func matchBodyMapReason(data map[string]interface{}, rule map[string]interface{}) (bool, string) {
	return matchValueReason(data, rule, "")
}

func matchValueReason(data, rule any, path string) (bool, string) {
	field, problem := valueMismatch(data, rule, true)
	if problem == "" {
		return true, ""
	}
	if path != "" && field != "" {
		path += "."
	}
	return false, fmt.Sprintf(problem, path+field)
}

func matchValue(data, rule any) bool {
	_, problem := valueMismatch(data, rule, false)
	return problem == ""
}

// Return a field and a static format string. Only build the path while
// unwinding a failed constraint. Array candidates need no diagnostics:
// thousands of nonmatches can be followed by a single successful match.
func valueMismatch(data, rule any, report bool) (string, string) {
	switch rv := rule.(type) {
	case map[string]any:
		dm, ok := data.(map[string]any)
		if !ok {
			return "", "body field %s not object"
		}
		for k, v := range rv {
			dv, ok := dm[k]
			if !ok {
				return k, "missing body field %s"
			}
			if child, problem := valueMismatch(dv, v, report); problem != "" {
				if report && child != "" {
					k += "." + child
				}
				return k, problem
			}
		}
	case []any:
		da, ok := data.([]any)
		if !ok {
			return "", "body field %s not array"
		}
		for _, want := range rv {
			// Format a numeric rule once for the entire candidate scan.
			if text, ok := numericText(want); ok {
				want = json.Number(text)
			}
			if !slices.ContainsFunc(da, func(elem any) bool { return matchValue(elem, want) }) {
				return "", "body field %s missing element"
			}
		}
	default:
		if !numericEqual(data, rule) && data != rule {
			return "", "body field %s value mismatch"
		}
	}
	return "", ""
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
		if !ok || !check.matchesPath(rule.Segments, segments, allowMode) {
			continue
		}
		if check.r == nil {
			return cons, true, ""
		}
		if ok, reason := check.matches(cons, allowMode); ok {
			return cons, true, ""
		} else if firstReason == "" {
			firstReason = reason
		}
	}
	return RequestConstraint{}, false, firstReason
}
