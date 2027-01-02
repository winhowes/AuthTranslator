package main

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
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
	checkServiceFlags(&report)
	_, err = io.WriteString(w, report.String())
	return err
}

// Show which settings will be ignored, without echoing flag values.
func checkServiceFlags(report *strings.Builder) {
	for _, source := range configuredSources() {
		if source.url != "" && source.file != "" && explicitFlag(source.name) {
			fmt.Fprintf(report, "  warning  -%s-url overrides -%s. Choose one source.\n", source.name, source.name)
		}
	}
	if *watch && len(watchPaths()) == 0 {
		report.WriteString("  warning  -watch has no local files to monitor. Use SIGHUP to reload URLs.\n")
	}
	if *enableHTTP3 && *tlsCert == "" {
		report.WriteString("  warning  -enable-http3 has no effect without -tls-cert and -tls-key.\n")
	}
	if *disableXATInt && *xAtIntHost != "" {
		report.WriteString("  warning  -disable_x_at_int overrides -x_at_int_host. Routing uses Host only.\n")
	}
	if _, ok := parseLevel(*logLevel); !ok {
		report.WriteString("  warning  Unknown -log-level. Using INFO. Choose DEBUG, INFO, WARN or ERROR.\n")
	}
	if _, ok := parseLogFormat(*logFormat); !ok {
		report.WriteString("  warning  Unknown -log-format. Using text. Choose text or json.\n")
	}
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

func policyCount(callers *policy) string {
	if callers == nil {
		return "off"
	}
	return strconv.Itoa(len(callers.callers))
}

func hasNamedCallers(callers *policy) bool {
	for _, c := range callers.entries() {
		if c.ID != "*" {
			return true
		}
	}
	return false
}

func (c *preparedConfig) describeRoute(report *strings.Builder, name string) {
	route := c.routes[name]
	allow := c.allow[name]
	allowed := policyCount(allow)
	if allow != nil && len(allow.callers) == 0 {
		allowed = "block-all"
	}
	fmt.Fprintf(report, "  %s  incoming=%s  outgoing=%s  allowlist=%s  denylist=%s\n",
		name, chainNames(route.IncomingAuth), chainNames(route.OutgoingAuth), allowed, policyCount(c.deny[name]))

	identifies := route.checkAuthentication(report)
	if !identifies && (hasNamedCallers(allow) || hasNamedCallers(c.deny[name])) {
		fmt.Fprintf(report, "    warning  %s cannot match named callers in its policies. Configure an incoming plugin that supplies a caller ID.\n", name)
	}
}

// Only warn about dependencies declared by the configured plugins.
// Custom plugins can supply additional checks or identity information.
func (route *Integration) checkAuthentication(report *strings.Builder) bool {
	name := route.Name
	var authenticates, identifies, verifiedToken bool
	removed := make(map[string]int)
	for index, step := range route.IncomingAuth {
		p := authplugins.GetIncoming(step.Type)
		identifies = identifies || authplugins.CanIdentify(p, step.parsed)
		authenticates = authenticates || step.Type != "passthrough"
		reader, ok := step.parsed.(authplugins.FieldReader)
		if !ok {
			continue
		}
		fields := reader.IncomingFields()
		verifiedToken = verifiedToken || fields.ProvidesVerifiedToken
		for _, header := range fields.Headers {
			key := http.CanonicalHeaderKey(header)
			if previous, ok := removed[key]; ok {
				fmt.Fprintf(report, "    warning  %s incoming_auth[%d] (%s) needs a header removed by incoming_auth[%d] (%s). Choose distinct credential headers.\n", name, index, step.Type, previous, route.IncomingAuth[previous].Type)
			} else {
				removed[key] = index
			}
		}
	}
	if route.CredentialSelection != "" {
		fmt.Fprintf(report, "    credential_selection=%s\n", route.CredentialSelection)
	}
	if route.CredentialSelection == secrets.Sticky && !identifies {
		fmt.Fprintf(report, "    warning  %s sticky credentials need a caller ID. Verify a named caller or use sticky_header with X-AT-Affinity.\n", name)
	}
	if _, stripped := removed[affinityHeader]; stripped && route.CredentialSelection == secrets.StickyHeader {
		fmt.Fprintf(report, "    warning  %s removes X-AT-Affinity before sticky_header selection. Use a separate authentication header.\n", name)
	}
	if !authenticates {
		fmt.Fprintf(report, "    warning  %s has no incoming authentication\n", name)
	}
	for index, step := range route.OutgoingAuth {
		writer, ok := step.parsed.(authplugins.FieldWriter)
		if !ok {
			continue
		}
		fields := writer.OutgoingFields()
		if fields.AccessCache != "" {
			fmt.Fprintf(report, "    outgoing_auth[%d] oauth_access_cache=%s\n", index, fields.AccessCache)
		}
		if fields.RefreshStore != "" {
			fmt.Fprintf(report, "    outgoing_auth[%d] oauth_refresh_store=%s\n", index, fields.RefreshStore)
		}
		if fields.RequiresCallerID && !identifies {
			fmt.Fprintf(report, "    warning  %s outgoing_auth[%d] (%s) needs a caller ID. Set caller_id on an incoming token or use an identity plugin.\n", name, index, step.Type)
		}
		if fields.RequiresVerifiedToken && !verifiedToken {
			fmt.Fprintf(report, "    warning  %s outgoing_auth[%d] (%s) needs a verified caller token. Use incoming jwt, google_oidc or oauth2 introspection.\n", name, index, step.Type)
		}
	}
	return identifies
}
