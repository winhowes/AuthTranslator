package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/winhowes/AuthTranslator/internal/configfile"
)

// Each snapshot owns both the public rule data and its read-only indexes.
// A missing policy and an explicit policy with no callers have different
// meanings. In particular, an empty allowlist blocks all callers.
type policies map[string]*policy

type policy struct {
	callers []policyCaller
	named   map[string]*policyCaller
	groups  []*policyCaller
}

func (p *policy) entries() []policyCaller {
	if p == nil {
		return nil
	}
	return p.callers
}

type policyCaller struct {
	CallerConfig
	selector *regexp.Regexp
	single   *singleRoute
	exact    map[routeKey][]policyRule
	patterns map[string][]policyRule
}

// With just one path the normalized method map is already a complete
// index. Only store additional predicates for methods that need them.
type singleRoute struct {
	candidate policyRule
	exact     bool
	key       string
	checks    map[string]*compiledConstraint
}

type routeKey struct{ method, path string }

type policyRule struct {
	order      int
	source     *CallRule
	regex      *regexp.Regexp
	caller     string
	constraint *compiledConstraint
}

func compilePolicy(name string, callers []CallerConfig, mode constraintMode, inMemory bool) (*policy, error) {
	p := &policy{callers: make([]policyCaller, len(callers)), named: make(map[string]*policyCaller, len(callers))}
	patterns := make(patternCache)
	groups := make(map[configfile.Pattern]bool)
	for i, c := range callers {
		entry := &p.callers[i]
		id := c.ID
		if c.IDRegex != "" {
			if id != "" || groups[c.IDRegex] {
				return nil, fmt.Errorf("caller %d needs a unique id_regex and no id", i)
			}
			selector, err := patterns.compile(string(c.IDRegex))
			if err != nil {
				return nil, fmt.Errorf("caller %d id_regex: %w", i, err)
			}
			groups[c.IDRegex] = true
			entry.selector = selector
			p.groups = append(p.groups, entry)
			id = fmt.Sprintf("id_regex[%d]", i)
		} else {
			if id == "" {
				id = "*"
				c.ID = id
			}
			if p.named[id] != nil {
				return nil, fmt.Errorf("duplicate caller id %q", id)
			}
			p.named[id] = entry
		}
		if mode == allowMode && !inMemory && c.Rules == nil && len(c.Capabilities) == 0 {
			return nil, fmt.Errorf("caller %q has no rules or capabilities", id)
		}
		rules, err := compileCaller(name, id, c, inMemory && mode == allowMode)
		if err != nil {
			return nil, err
		}
		if inMemory {
			if err := detachConstraints(rules); err != nil {
				return nil, err
			}
		}
		entry.CallerConfig = CallerConfig{ID: c.ID, IDRegex: c.IDRegex, Rules: rules}
		if err := entry.index(id, patterns); err != nil {
			return nil, fmt.Errorf("caller %q: %w", id, err)
		}
	}
	return p, nil
}

func (c *policyCaller) index(id string, cache patternCache) error {
	for i := range c.Rules {
		r := &c.Rules[i]
		var pattern *regexp.Regexp
		if r.PathRegex != "" {
			re, err := cache.compile(string(r.PathRegex))
			if err != nil {
				return fmt.Errorf("rule %d path_regex: %w", i, err)
			}
			pattern = re
		}
		isPattern := pattern != nil || slices.Contains(r.Segments, "*") || slices.Contains(r.Segments, "**")
		base := policyRule{order: i, source: r, caller: id, regex: pattern}
		if len(c.Rules) == 1 {
			c.single = &singleRoute{candidate: base, exact: !isPattern, key: cleanPath(r.Path)}
		}
		for method, cons := range r.Methods {
			compiled, err := cache.constraint(cons)
			if err != nil {
				return fmt.Errorf("rule %d %s: %w", i, method, err)
			}
			c.addRoute(base, method, isPattern, compiled)
		}
	}
	return nil
}

func (c *policyCaller) addRoute(rule policyRule, method string, isPattern bool, cons *compiledConstraint) {
	if c.single != nil {
		c.single.add(method, cons)
		return
	}
	rule.constraint = cons
	if isPattern {
		if c.patterns == nil {
			c.patterns = make(map[string][]policyRule)
		}
		c.patterns[method] = append(c.patterns[method], rule)
		return
	}
	if c.exact == nil {
		c.exact = make(map[routeKey][]policyRule)
	}
	key := routeKey{method, cleanPath(rule.source.Path)}
	c.exact[key] = append(c.exact[key], rule)
}

func (s *singleRoute) add(method string, cons *compiledConstraint) {
	if cons == nil {
		return
	}
	if len(s.candidate.source.Methods) == 1 {
		s.candidate.constraint = cons
		return
	}
	if s.checks == nil {
		s.checks = make(map[string]*compiledConstraint)
	}
	s.checks[method] = cons
}

// Each list has its own search order and diagnostics. The request's
// parsed paths, query and body are shared across both searches. Pass the
// request separately so the cached input strings in this search do not
// cause the entire requestCheck to escape to the heap.
type policySearch struct {
	method, path string
	mode         constraintMode
	first        constraintMiss
}

// A named grant overrides matching groups, and groups override the wildcard.
// Even an empty matching grant shadows the next tier. Denials are additive.
func (check *requestCheck) lookup(p *policy, id, path, method string, mode constraintMode) (*policyRule, constraintMiss) {
	if p == nil {
		return nil, constraintMiss{}
	}
	search := policySearch{method: strings.ToUpper(method), path: path, mode: mode}
	if id != "" && id != "*" {
		if caller := p.named[id]; caller != nil {
			match := search.matchRoutes(check, caller)
			if match != nil || mode == allowMode {
				return match, search.first
			}
		}
		selected := false
		for _, group := range p.groups {
			if group.selector.MatchString(id) {
				selected = true
				if match := search.matchRoutes(check, group); match != nil {
					return match, search.first
				}
			}
		}
		if selected && mode == allowMode {
			return nil, search.first
		}
	}
	if fallback := p.named["*"]; fallback != nil {
		match := search.matchRoutes(check, fallback)
		return match, search.first
	}
	return nil, search.first
}

// Merge only the relevant exact and pattern rules in configuration order.
// This keeps the first mismatch diagnostic and lazy body reads intact.
func (s *policySearch) matchRoutes(check *requestCheck, c *policyCaller) *policyRule {
	if c.single != nil {
		return s.matchSingle(check, c.single)
	}
	patterns := c.patterns[s.method]
	if len(patterns) == 0 && c.exact == nil {
		return nil
	}
	p := &check.path
	p.prepare(check.r, s.path)
	var exact []policyRule
	if c.exact != nil && p.canMatchExact(s.mode) {
		exact = c.exact[routeKey{s.method, p.clean}]
	}
	for len(exact) != 0 || len(patterns) != 0 {
		var candidate *policyRule
		if len(patterns) == 0 || len(exact) != 0 && exact[0].order < patterns[0].order {
			candidate, exact = &exact[0], exact[1:]
		} else {
			candidate, patterns = &patterns[0], patterns[1:]
			if !p.matches(candidate, s.mode) {
				continue
			}
		}
		if s.satisfies(check, candidate.constraint) {
			return candidate
		}
	}
	return nil
}

func (s *policySearch) matchSingle(check *requestCheck, route *singleRoute) *policyRule {
	if _, ok := route.candidate.source.Methods[s.method]; !ok {
		return nil
	}
	p := &check.path
	p.prepare(check.r, s.path)
	if route.exact {
		if p.clean != route.key || !p.canMatchExact(s.mode) {
			return nil
		}
	} else if !p.matches(&route.candidate, s.mode) {
		return nil
	}
	cons := route.candidate.constraint
	if route.checks != nil {
		cons = route.checks[s.method]
	}
	if !s.satisfies(check, cons) {
		return nil
	}
	return &route.candidate
}

func (s *policySearch) satisfies(check *requestCheck, c *compiledConstraint) bool {
	if check.r == nil || c == nil {
		return true
	}
	ok, miss := check.evaluate(c, s.mode, s.mode == allowMode && s.first.format == "")
	if !ok && s.first.format == "" {
		s.first = miss
	}
	return ok
}
