package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
)

// Check the startup snapshot without publishing it or opening a listener.
// Include configured names and counts, never source URLs or auth parameters.
func checkConfiguration(w io.Writer) error {
	next, err := prepareConfig(policyFiles{})
	if err != nil {
		return err
	}
	defer next.close()

	var report strings.Builder
	fmt.Fprintf(&report, "Configuration valid  integrations=%d\n", len(next.routes))
	for _, name := range slices.Sorted(maps.Keys(next.routes)) {
		next.describeRoute(&report, name)
	}
	_, err = io.WriteString(w, report.String())
	return err
}

func chainNames(chain []AuthPluginConfig) string {
	if len(chain) == 0 {
		return "none"
	}
	names := make([]string, len(chain))
	for i, plugin := range chain {
		names[i] = plugin.Type
	}
	return strings.Join(names, ",")
}

func policyCount[T any](callers map[string]T) string {
	if callers == nil {
		return "off"
	}
	return strconv.Itoa(len(callers))
}

func hasNamedCallers[T any](callers map[string]T) bool {
	for id := range callers {
		if id != "*" {
			return true
		}
	}
	return false
}

func (c *preparedConfig) describeRoute(report *strings.Builder, name string) {
	route := c.routes[name]
	allow := c.allow[name]
	allowed := policyCount(allow)
	if allow != nil && len(allow) == 0 {
		allowed = "block-all"
	}
	fmt.Fprintf(report, "  %s  incoming=%s  outgoing=%s  allowlist=%s  denylist=%s\n",
		name, chainNames(route.IncomingAuth), chainNames(route.OutgoingAuth), allowed, policyCount(c.deny[name]))

	var authenticates, identifies bool
	for _, step := range route.IncomingAuth {
		p := authplugins.GetIncoming(step.Type)
		_, identifier := p.(authplugins.Identifier)
		_, combined := p.(authplugins.CallerAuthenticator)
		identifies = identifies || identifier || combined
		authenticates = authenticates || step.Type != "passthrough"
	}
	if !authenticates {
		fmt.Fprintf(report, "    warning  %s has no incoming authentication\n", name)
	}
	if !identifies && (hasNamedCallers(allow) || hasNamedCallers(c.deny[name])) {
		fmt.Fprintf(report, "    warning  %s cannot match named callers in its policies. Configure an incoming plugin that supplies a caller ID.\n", name)
	}
}
