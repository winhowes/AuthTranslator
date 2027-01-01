package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v4"

	authplugins "github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/cmd/allowlist/plugins"
	"github.com/winhowes/AuthTranslator/internal/configfile"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

var (
	file        = flag.String("file", "allowlist.yaml", "allowlist file")
	yamlMarshal = yaml.Marshal
	writeFile   = configfile.Write
	exitFunc    = os.Exit
)

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), "Usage: allowlist [options] <command>\n\n")
	fmt.Fprintf(flag.CommandLine.Output(), "Commands:\n  list   show plugin capabilities\n  add    update the allowlist\n  remove delete an entry from the allowlist\n\nOptions:\n")
	flag.PrintDefaults()
}

func main() {
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() < 1 || (flag.Arg(0) == "list" && flag.NArg() != 1) {
		usage()
		os.Exit(1)
	}
	switch flag.Arg(0) {
	case "list":
		listCaps()
	case "add":
		if !addEntry(flag.Args()[1:]) {
			os.Exit(1)
		}
	case "remove":
		if !removeEntry(flag.Args()[1:]) {
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(1)
	}
}

func listCaps() {
	list := plugins.List()
	integrations := make([]string, 0, len(list))
	for integ := range list {
		integrations = append(integrations, integ)
	}
	sort.Strings(integrations)
	for _, integ := range integrations {
		caps := list[integ]
		fmt.Println(integ + ":")
		names := make([]string, 0, len(caps))
		for name := range caps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			spec := caps[name]
			fmt.Printf("  %s (params: %s)\n", name, strings.Join(spec.Params, ","))
		}
	}
}

func validTarget(integration, caller string) bool {
	if integration == "" {
		fmt.Fprintln(os.Stderr, "invalid -integration, use letters A-Z or a-z, digits, dots, hyphens and underscores")
		return false
	}
	if caller != "*" && !authplugins.ValidCallerID(caller) {
		fmt.Fprintln(os.Stderr, "invalid -caller, remove surrounding spaces and control characters")
		return false
	}
	return true
}

func addEntry(args []string) bool {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: allowlist add [flags]\n\n")
		fs.PrintDefaults()
	}
	integ := fs.String("integration", "", "integration name")
	caller := fs.String("caller", "", "caller id")
	capName := fs.String("capability", "", "capability name, e.g. post_as or slack.post_as for a named route")
	paramList := fs.String("params", "", "comma separated key=value")
	fs.Parse(args)
	if fs.NArg() != 0 || *integ == "" || *caller == "" || *capName == "" {
		fmt.Println("-integration, -caller and -capability required, no positional arguments allowed")
		fs.Usage()
		return false
	}
	wantName := endpoint.IntegrationName(*integ)
	if !validTarget(wantName, *caller) {
		return false
	}
	params, err := parseParams(*paramList)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}

	grant := plugins.CapabilityConfig{Name: plugins.CapabilityName(wantName, *capName), Params: params}
	if err := plugins.ValidateCapability(wantName, grant); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}

	entries, err := readEntries(true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	// find integration
	var entry *plugins.AllowlistEntry
	for i := range entries {
		if strings.EqualFold(entries[i].Integration, wantName) {
			entry = &entries[i]
			break
		}
	}
	if entry == nil {
		entries = append(entries, plugins.AllowlistEntry{Integration: wantName})
		entry = &entries[len(entries)-1]
	} else {
		entry.Integration = wantName
	}
	// find caller
	var callerCfg *plugins.CallerConfig
	for i := range entry.Callers {
		if callerID(entry.Callers[i]) == *caller {
			callerCfg = &entry.Callers[i]
			break
		}
	}
	if callerCfg == nil {
		entry.Callers = append(entry.Callers, plugins.CallerConfig{ID: *caller})
		callerCfg = &entry.Callers[len(entry.Callers)-1]
	}
	replaced := false
	for i := range callerCfg.Capabilities {
		if plugins.CapabilityName(wantName, callerCfg.Capabilities[i].Name) == grant.Name {
			callerCfg.Capabilities[i] = grant
			replaced = true
			break
		}
	}
	if !replaced {
		callerCfg.Capabilities = append(callerCfg.Capabilities, grant)
	}

	saveEntries(entries)
	return true
}

func callerID(c plugins.CallerConfig) string {
	if c.ID == "" {
		return "*"
	}
	return c.ID
}

func readEntries(create bool) ([]plugins.AllowlistEntry, error) {
	var entries []plugins.AllowlistEntry
	if err := configfile.Read(*file, &entries, create); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(entries))
	for i, entry := range entries {
		name := endpoint.IntegrationName(entry.Integration)
		if name == "" || names[name] || entry.Callers == nil {
			return nil, fmt.Errorf("entry %d needs a unique, valid integration name and a callers list", i)
		}
		names[name] = true
		seen := make(map[string]bool, len(entry.Callers))
		for _, caller := range entry.Callers {
			id := callerID(caller)
			if seen[id] || (id != "*" && !authplugins.ValidCallerID(id)) {
				return nil, fmt.Errorf("invalid or duplicate caller in %s", name)
			}
			seen[id] = true
		}
	}
	return entries, nil
}

func saveEntries(entries []plugins.AllowlistEntry) {
	out, err := yamlMarshal(entries)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitFunc(1)
	}
	if err := writeFile(*file, out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitFunc(1)
	}
}

func parseParams(paramList string) (map[string]interface{}, error) {
	if strings.TrimSpace(paramList) == "" {
		return nil, nil
	}
	params := make(map[string]interface{})
	items, err := splitParamList(paramList)
	if err != nil {
		return nil, err
	}
	for _, kv := range items {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return nil, fmt.Errorf("invalid param %q, expected key=value", kv)
		}
		key := strings.TrimSpace(parts[0])
		if _, exists := params[key]; exists {
			return nil, fmt.Errorf("duplicate capability parameter %s", key)
		}
		value, err := parseParamValue(strings.TrimSpace(parts[1]))
		if err != nil {
			return nil, fmt.Errorf("invalid value for param %s: %w", key, err)
		}
		params[key] = value
	}
	return params, nil
}

func splitParamList(paramList string) ([]string, error) {
	var parts []string
	start := 0
	depth := 0
	inQuote := false
	escaped := false
	for i, r := range paramList {
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			switch r {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch r {
		case '"':
			inQuote = true
		case '[', '{':
			depth++
		case ']', '}':
			if depth == 0 {
				return nil, fmt.Errorf("invalid params: unmatched %q", r)
			}
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, paramList[start:i])
				start = i + 1
			}
		}
	}
	if inQuote {
		return nil, fmt.Errorf("invalid params: unterminated quoted value")
	}
	if depth != 0 {
		return nil, fmt.Errorf("invalid params: unmatched bracket or brace")
	}
	parts = append(parts, paramList[start:])
	return parts, nil
}

func parseParamValue(raw string) (interface{}, error) {
	if raw == "" {
		return "", nil
	}
	switch raw[0] {
	case '[', '{', '"':
		var v interface{}
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, err
		}
		return v, nil
	}
	switch raw {
	case "null":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return raw, nil
	}
}

func removeEntry(args []string) bool {
	fs := flag.NewFlagSet("remove", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: allowlist remove [flags]\n\n")
		fs.PrintDefaults()
	}
	integ := fs.String("integration", "", "integration name")
	caller := fs.String("caller", "", "caller id")
	capName := fs.String("capability", "", "capability name, e.g. post_as or slack.post_as for a named route")
	fs.Parse(args)

	if fs.NArg() != 0 || *integ == "" || *caller == "" || *capName == "" {
		fmt.Println("-integration, -caller and -capability required, no positional arguments allowed")
		fs.Usage()
		return false
	}
	wantName := endpoint.IntegrationName(*integ)
	if !validTarget(wantName, *caller) {
		return false
	}

	entries, err := readEntries(false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}

	for ei := range entries {
		entry := &entries[ei]
		if !strings.EqualFold(entry.Integration, wantName) {
			continue
		}
		for ci := range entry.Callers {
			c := &entry.Callers[ci]
			if callerID(*c) != *caller {
				continue
			}
			prev := len(c.Capabilities)
			name := plugins.CapabilityName(wantName, *capName)
			c.Capabilities = slices.DeleteFunc(c.Capabilities, func(cap plugins.CapabilityConfig) bool {
				return plugins.CapabilityName(wantName, cap.Name) == name
			})
			if len(c.Capabilities) == prev {
				return true
			}
			if len(c.Capabilities) == 0 && c.Rules == nil {
				wildcard := slices.ContainsFunc(entry.Callers, func(other plugins.CallerConfig) bool {
					return callerID(other) == "*"
				})
				if *caller != "*" && wildcard {
					// Removing the caller would grant the wildcard's permissions.
					c.Rules = plugins.Rules{}
				} else {
					// An explicit empty caller list still protects this integration.
					entry.Callers = slices.Delete(entry.Callers, ci, ci+1)
				}
			}
			entry.Integration = wantName
			saveEntries(entries)
			return true
		}
	}
	return true
}
