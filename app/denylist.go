package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

var denylists = struct {
	sync.RWMutex
	m map[string]map[string][]CallRule
}{m: make(map[string]map[string][]CallRule)}

func buildDenylist(name string, callers []DenylistCaller) (map[string][]CallRule, error) {
	processed := make(map[string][]CallRule, len(callers))
	for ci, c := range callers {
		id := c.ID
		if id == "" {
			id = "*"
		}
		if _, dup := processed[id]; dup {
			return nil, fmt.Errorf("duplicate caller id %q in denylist %s (index %d)", id, name, ci)
		}
		rules, err := compileRules(id, c.Rules, false)
		if err != nil {
			return nil, err
		}
		processed[id] = rules
	}
	return processed, nil
}

// SetDenylist installs a snapshot of the rules for an integration.
func SetDenylist(name string, callers []DenylistCaller) error {
	name = endpoint.IntegrationName(name)
	if name == "" {
		return fmt.Errorf("invalid integration name")
	}
	processed, err := buildDenylist(name, callers)
	if err != nil {
		return err
	}

	for _, rules := range processed {
		if err := detachConstraints(rules); err != nil {
			return err
		}
	}
	denylists.Lock()
	denylists.m[name] = processed
	denylists.Unlock()
	return nil
}

// GetDenylist returns an independent copy of the rules for an integration.
func GetDenylist(name string) []DenylistCaller {
	denylists.RLock()
	callers := denylists.m[endpoint.IntegrationName(name)]
	denylists.RUnlock()
	res := make([]DenylistCaller, 0, len(callers))
	for id, rules := range callers {
		res = append(res, DenylistCaller{ID: id, Rules: cloneRules(rules)})
	}
	return res
}

func matchDenylist(i *Integration, callerID string, r *http.Request) (bool, string) {
	denylists.RLock()
	callers := denylists.m[endpoint.IntegrationName(i.Name)]
	denylists.RUnlock()
	return (&requestCheck{r: r}).denied(callers, callerID)
}

func (check *requestCheck) denied(callers map[string][]CallRule, callerID string) (bool, string) {
	if len(callers) == 0 {
		return false, ""
	}

	if callerID == "" {
		callerID = "*"
	}

	segments := check.path(check.r.URL.Path)
	method := strings.ToUpper(check.r.Method)

	if rules, ok := callers[callerID]; ok {
		if matched, path := check.matchDenylistRules(rules, segments, method); matched {
			return true, fmt.Sprintf("denylist matched caller %s %s %s", callerID, method, path)
		}
	}
	if callerID != "*" {
		if rules, ok := callers["*"]; ok {
			if matched, path := check.matchDenylistRules(rules, segments, method); matched {
				return true, fmt.Sprintf("denylist matched caller * %s %s", method, path)
			}
		}
	}
	return false, ""
}

func (check *requestCheck) matchDenylistRules(rules []CallRule, segments []string, method string) (bool, string) {
	for _, rule := range rules {
		if !check.matchesPath(rule.Segments, segments, denyMode) {
			continue
		}
		cons, ok := rule.Methods[method]
		if !ok {
			continue
		}
		if ok, _ := check.evaluate(cons, denyMode, false); ok {
			return true, rule.Path
		}
	}
	return false, ""
}
