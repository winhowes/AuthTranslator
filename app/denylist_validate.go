package main

import (
	"fmt"
	"strings"
)

func compileDenylists(entries []DenylistEntry) (map[string]map[string][]CallRule, error) {
	result := make(map[string]map[string][]CallRule, len(entries))
	for i, e := range entries {
		name := strings.ToLower(e.Integration)
		if name == "" {
			return nil, fmt.Errorf("denylist entry %d missing integration", i)
		}
		if !nameRegexp.MatchString(name) || e.Callers == nil {
			return nil, fmt.Errorf("denylist entry %d requires a valid integration and a callers list", i)
		}
		if _, dup := result[name]; dup {
			return nil, fmt.Errorf("duplicate integration %s in denylist", name)
		}
		callers, err := buildDenylistForReload(name, e.Callers)
		if err != nil {
			return nil, fmt.Errorf("integration %s: %w", name, err)
		}
		result[name] = callers
	}
	return result, nil
}
