package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

var denylists = struct {
	sync.RWMutex
	m map[string]map[string][]CallRule
}{m: make(map[string]map[string][]CallRule)}

func validateDenylistCallers(name string, callers []DenylistCaller) error {
	seen := make(map[string]struct{})
	for ci, c := range callers {
		id := c.ID
		if id == "" {
			id = "*"
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate caller id %q in denylist %s (index %d)", id, name, ci)
		}
		seen[id] = struct{}{}
		if err := validatePolicyRules(id, c.Rules); err != nil {
			return err
		}
	}
	return nil
}

func buildDenylist(name string, callers []DenylistCaller) (map[string][]CallRule, error) {
	name = strings.ToLower(name)
	if err := validateDenylistCallers(name, callers); err != nil {
		return nil, err
	}

	processed := make(map[string][]CallRule, len(callers))
	for _, caller := range callers {
		id := caller.ID
		if id == "" {
			id = "*"
		}
		rules := make([]CallRule, len(caller.Rules))
		for i := range caller.Rules {
			r := caller.Rules[i]
			normalizeRule(&r)
			rules[i] = r
		}
		processed[id] = rules
	}
	return processed, nil
}

func SetDenylist(name string, callers []DenylistCaller) error {
	processed, err := buildDenylist(name, callers)
	if err != nil {
		return err
	}

	denylists.Lock()
	denylists.m[strings.ToLower(name)] = processed
	denylists.Unlock()
	return nil
}

func GetDenylist(name string) []DenylistCaller {
	denylists.RLock()
	callers := denylists.m[strings.ToLower(name)]
	res := make([]DenylistCaller, 0, len(callers))
	for id, rules := range callers {
		copyRules := make([]CallRule, len(rules))
		for i := range rules {
			copyRules[i] = rules[i]
		}
		res = append(res, DenylistCaller{ID: id, Rules: copyRules})
	}
	denylists.RUnlock()
	return res
}

func matchDenylist(i *Integration, callerID string, r *http.Request) (bool, string) {
	denylists.RLock()
	callers := denylists.m[strings.ToLower(i.Name)]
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
		if ok, _ := check.matches(cons, denyMode); ok {
			return true, rule.Path
		}
	}
	return false, ""
}
