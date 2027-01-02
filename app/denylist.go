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
	m policies
}{m: make(policies)}

func buildDenylist(name string, callers []DenylistCaller) (*policy, error) {
	return compileDenylist(name, callers, false)
}

func compileDenylist(name string, callers []DenylistCaller, inMemory bool) (*policy, error) {
	entries := make([]CallerConfig, len(callers))
	for i, c := range callers {
		entries[i] = CallerConfig{ID: c.ID, IDRegex: c.IDRegex, Rules: c.Rules}
	}
	return compilePolicy(name, entries, denyMode, inMemory)
}

// SetDenylist installs a snapshot of the rules for an integration.
func SetDenylist(name string, callers []DenylistCaller) error {
	name = endpoint.IntegrationName(name)
	if name == "" {
		return fmt.Errorf("invalid integration name")
	}
	processed, err := compileDenylist(name, callers, true)
	if err != nil {
		return err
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
	entries := callers.entries()
	res := make([]DenylistCaller, len(entries))
	for i, c := range entries {
		res[i] = DenylistCaller{ID: c.ID, IDRegex: c.IDRegex, Rules: cloneRules(c.Rules)}
	}
	return res
}

func matchDenylist(i *Integration, callerID string, r *http.Request) (bool, string) {
	denylists.RLock()
	callers := denylists.m[endpoint.IntegrationName(i.Name)]
	denylists.RUnlock()
	return (&requestCheck{r: r}).denied(callers, callerID)
}

func (check *requestCheck) denied(callers *policy, callerID string) (bool, string) {
	matched, _ := check.lookup(callers, callerID, check.r.URL.Path, check.r.Method, denyMode)
	if matched == nil {
		return false, ""
	}
	path := matched.source.Path
	if matched.regex != nil {
		path = "path_regex"
	}
	return true, fmt.Sprintf("denylist matched caller %s %s %s", matched.caller, strings.ToUpper(check.r.Method), path)
}
