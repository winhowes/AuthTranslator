package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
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
	fmt.Fprintf(flag.CommandLine.Output(), "Commands:\n  list [preset]  show available capabilities\n  add            set grants for a caller and capability\n  remove         revoke those grants\n\nOptions:\n")
	flag.PrintDefaults()
}

func main() {
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() < 1 {
		usage()
		os.Exit(1)
	}
	switch flag.Arg(0) {
	case "list":
		if !listCaps(flag.Args()[1:]) {
			os.Exit(1)
		}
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

func listCaps(args []string) bool {
	list := plugins.List()
	var presets []string
	switch len(args) {
	case 0:
		presets = slices.Sorted(maps.Keys(list))
	case 1:
		preset := strings.ToLower(args[0])
		if preset == "-h" || preset == "-help" || preset == "--help" {
			fmt.Fprintln(flag.CommandLine.Output(), "Usage: allowlist list [preset]")
			return true
		}
		if _, ok := list[preset]; !ok {
			fmt.Fprintf(os.Stderr, "unknown preset %q, run allowlist list to see all capabilities\n", args[0])
			return false
		}
		presets = []string{preset}
	default:
		usage()
		return false
	}
	for _, preset := range presets {
		caps := list[preset]
		fmt.Println(preset + ":")
		for _, name := range slices.Sorted(maps.Keys(caps)) {
			if params := caps[name].Params; len(params) > 0 {
				fmt.Printf("  %s (params: %s)\n", name, strings.Join(params, ","))
			} else {
				fmt.Println("  " + name)
			}
		}
	}
	return true
}

type callerSelector struct {
	id, pattern string
}

func selector(c plugins.CallerConfig) callerSelector {
	if c.ID == "" && c.IDRegex == "" {
		return callerSelector{id: "*"}
	}
	return callerSelector{id: c.ID, pattern: string(c.IDRegex)}
}

func (s callerSelector) validate() error {
	if s.pattern != "" {
		if _, err := configfile.CompilePattern(s.pattern); s.id != "" || err != nil {
			return fmt.Errorf("use a valid -caller-regex without -caller")
		}
	} else if s.id != "*" && !authplugins.ValidCallerID(s.id) {
		return fmt.Errorf("invalid -caller, remove surrounding spaces and control characters")
	}
	return nil
}

// Removing the final grant must not expose a lower-priority grant.
// Matching regex groups are peers, so they only shadow the wildcard.
func (s callerSelector) shadows(callers []plugins.CallerConfig) bool {
	if s.id == "*" {
		return false
	}
	for _, c := range callers {
		other := selector(c)
		if other.id == "*" {
			return true
		}
		if s.id != "" && other.pattern != "" {
			// readEntries validated every selector before editing.
			re, _ := configfile.CompilePattern(other.pattern)
			if re.MatchString(s.id) {
				return true
			}
		}
	}
	return false
}

type grantEdit struct {
	integration, capability string
	caller                  callerSelector
	groups                  []string
}

func parseEdit(command string, args []string) (grantEdit, bool) {
	var edit grantEdit
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: allowlist %s [flags]\n\n", command)
		fs.PrintDefaults()
	}
	fs.StringVar(&edit.integration, "integration", "", "integration name")
	fs.StringVar(&edit.caller.id, "caller", "", "caller ID")
	fs.StringVar(&edit.caller.pattern, "caller-regex", "", "whole caller ID pattern, instead of -caller")
	fs.StringVar(&edit.capability, "capability", "", "capability name, e.g. post_as or slack.post_as for a named route")
	if command == "add" {
		fs.Func("params", "comma-separated key=value pairs, repeat for multiple grants", func(group string) error {
			edit.groups = append(edit.groups, group)
			return nil
		})
	}
	fs.Parse(args)
	if fs.NArg() != 0 || edit.integration == "" || (edit.caller == callerSelector{}) || edit.capability == "" {
		fmt.Println("-integration, -capability and either -caller or -caller-regex required, no positional arguments allowed")
		fs.Usage()
		return edit, false
	}
	edit.integration = endpoint.IntegrationName(edit.integration)
	edit.capability = plugins.CapabilityName(edit.integration, edit.capability)
	if edit.integration == "" {
		fmt.Fprintln(os.Stderr, "invalid -integration, use letters A-Z or a-z, digits, dots, hyphens and underscores")
		return edit, false
	}
	if err := edit.caller.validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return edit, false
	}
	return edit, true
}

// A capability can occur multiple times with different resource limits.
// Replace the whole set at the first match and preserve unrelated grants.
func (e grantEdit) replace(c *plugins.CallerConfig, grants []plugins.CapabilityConfig) bool {
	matches := func(g plugins.CapabilityConfig) bool {
		return plugins.CapabilityName(e.integration, g.Name) == e.capability
	}
	first := slices.IndexFunc(c.Capabilities, matches)
	if first < 0 {
		c.Capabilities = append(c.Capabilities, grants...)
		return len(grants) > 0
	}
	rest := slices.DeleteFunc(c.Capabilities, matches)
	c.Capabilities = slices.Insert(rest, first, grants...)
	return true
}

func addEntry(args []string) bool {
	edit, ok := parseEdit("add", args)
	if !ok {
		return false
	}
	if len(edit.groups) == 0 {
		edit.groups = []string{""}
	}
	grants := make([]plugins.CapabilityConfig, 0, len(edit.groups))
	for i, group := range edit.groups {
		params, err := parseParams(group)
		if err != nil {
			fmt.Fprintf(os.Stderr, "grant %d: %v\n", i+1, err)
			return false
		}
		grant := plugins.CapabilityConfig{Name: edit.capability, Params: params}
		if err := plugins.ValidateCapability(edit.integration, grant); err != nil {
			fmt.Fprintf(os.Stderr, "grant %d: %v\n", i+1, err)
			return false
		}
		grants = append(grants, grant)
	}
	entries, err := readEntries(true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}
	// find integration
	var entry *plugins.AllowlistEntry
	for i := range entries {
		if strings.EqualFold(entries[i].Integration, edit.integration) {
			entry = &entries[i]
			break
		}
	}
	if entry == nil {
		entries = append(entries, plugins.AllowlistEntry{Integration: edit.integration})
		entry = &entries[len(entries)-1]
	} else {
		entry.Integration = edit.integration
	}
	// find caller
	var callerCfg *plugins.CallerConfig
	for i := range entry.Callers {
		if selector(entry.Callers[i]) == edit.caller {
			callerCfg = &entry.Callers[i]
			break
		}
	}
	if callerCfg == nil {
		entry.Callers = append(entry.Callers, plugins.CallerConfig{ID: edit.caller.id, IDRegex: configfile.Pattern(edit.caller.pattern)})
		callerCfg = &entry.Callers[len(entry.Callers)-1]
	}
	edit.replace(callerCfg, grants)
	saveEntries(entries)
	return true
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
		seen := make(map[callerSelector]bool, len(entry.Callers))
		for _, caller := range entry.Callers {
			id := selector(caller)
			if seen[id] || id.validate() != nil {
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
	edit, ok := parseEdit("remove", args)
	if !ok {
		return false
	}
	entries, err := readEntries(false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return false
	}

	for ei := range entries {
		entry := &entries[ei]
		if !strings.EqualFold(entry.Integration, edit.integration) {
			continue
		}
		for ci := range entry.Callers {
			c := &entry.Callers[ci]
			if selector(*c) != edit.caller {
				continue
			}
			if !edit.replace(c, nil) {
				return true
			}
			if len(c.Capabilities) == 0 && c.Rules == nil {
				if edit.caller.shadows(entry.Callers) {
					c.Rules = plugins.Rules{}
				} else {
					// An explicit empty caller list still protects this integration.
					entry.Callers = slices.Delete(entry.Callers, ci, ci+1)
				}
			}
			entry.Integration = edit.integration
			saveEntries(entries)
			return true
		}
	}
	return true
}
