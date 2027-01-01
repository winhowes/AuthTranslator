package plugins

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

// Group the registered flags. Read only their declarations, since -help
// can appear after an operator has already supplied credentials.
func (f *presetFlags) usage() {
	const (
		route = iota
		upstream
		source
		credentials
		introspection
		providerTLS
		claims
		browser
	)
	titles := [...]string{
		"Route", "Upstream authentication", "Caller authentication (choose one)",
		"Caller credentials", "Introspection client", "Provider TLS (JWKS or introspection)",
		"JWT and introspection checks", "Browser WebSockets",
	}
	if f.webhookFlag == "" {
		titles[source] = "Caller authentication (optional, choose one)"
	}
	var groups [len(titles)][]*flag.Flag
	f.VisitAll(func(opt *flag.Flag) {
		group := upstream
		switch {
		case opt.Name == "name" || opt.Name == "domain" || opt.Name == "destination" || opt.Name == "cloud-id":
			group = route
		case opt.Name == f.webhookFlag || slices.Contains(callerSources, opt.Name):
			group = source
		case opt.Name == "caller-header" || opt.Name == "caller-prefix" || opt.Name == "caller-id" || opt.Name == "caller-algorithm":
			group = credentials
		case strings.HasPrefix(opt.Name, "caller-tls-"):
			group = providerTLS
		case slices.ContainsFunc(providerOptions, func(o providerOption) bool { return opt.Name == o.name }):
			group = introspection
		case strings.HasPrefix(opt.Name, "caller-"):
			group = claims
		case strings.HasPrefix(opt.Name, "websocket-"):
			group = browser
		}
		groups[group] = append(groups[group], opt)
	})
	w := f.Output()
	fmt.Fprintf(w, "integrations [-file PATH] [update] %s [options]\n", f.Name())
	for i, opts := range groups {
		if len(opts) == 0 {
			continue
		}
		fmt.Fprintln(w, "\n"+titles[i])
		for _, opt := range opts {
			kind, description := flag.UnquoteUsage(opt)
			name := "-" + opt.Name
			if kind != "" {
				name += " " + kind
			}
			fmt.Fprintf(w, "  %-32s %s\n", name, description)
		}
	}
}
