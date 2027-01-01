package main

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	yaml "go.yaml.in/yaml/v4"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/cmd/integrations/plugins"
	"github.com/winhowes/AuthTranslator/internal/configfile"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

var file = flag.String("file", "config.yaml", "config file")

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), "Usage: integrations [options] <list|rotate|update|delete|plugin> [plugin options]\n\n")
	fmt.Fprintf(flag.CommandLine.Output(), "Options:\n")
	flag.PrintDefaults()
	fmt.Fprintf(flag.CommandLine.Output(), "\nPresets: %s\n", strings.Join(plugins.List(), ", "))
	fmt.Fprintln(flag.CommandLine.Output(), "\nRun \"integrations <plugin> -help\" to see plugin flags.")
}

func main() {
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() < 1 {
		usage()
		os.Exit(1)
	}
	cmd := flag.Arg(0)
	args := flag.Args()[1:]

	if cmd == "list" {
		if len(args) != 0 {
			usage()
			os.Exit(1)
		}
		listIntegrations()
		return
	}
	if cmd == "delete" {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "delete requires integration name only. Put -file before delete")
			os.Exit(1)
		}
		if !deleteIntegration(args[0]) {
			fmt.Fprintln(os.Stderr, "integration not found")
			os.Exit(1)
		}
		return
	}
	if cmd == "rotate" {
		if err := rotate(args); err != nil && err != flag.ErrHelp {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	update := cmd == "update"
	if update {
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "update requires plugin name")
			os.Exit(1)
		}
		cmd, args = args[0], args[1:]
	}
	builder := plugins.Get(cmd)
	if builder == nil {
		fmt.Fprintf(os.Stderr, "unknown plugin %s\n", cmd)
		os.Exit(1)
	}
	integ, err := builder(args)
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if endpoint.IntegrationName(integ.Name) == "" {
		fmt.Fprintln(os.Stderr, "invalid integration name")
		os.Exit(1)
	}
	if update {
		updateIntegration(integ)
	} else {
		addIntegration(integ)
	}
}

func addIntegration(i plugins.Integration) {
	i.Name = strings.ToLower(i.Name)
	list, err := readConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, existing := range list {
		if strings.EqualFold(existing.Name, i.Name) {
			fmt.Fprintf(os.Stderr, "integration %s already exists\n", i.Name)
			os.Exit(1)
		}
	}
	list = append(list, i)
	if err := saveRoute(list, len(list)-1); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("integration added")
}

// Updates can inherit an existing verifier. Check the resulting route,
// without evaluating or changing unrelated entries in the file.
func saveRoute(list []plugins.Integration, index int) error {
	if err := plugins.ValidateCaller(list[index]); err != nil {
		return err
	}
	return writeConfig(list)
}

// Builders that only rotate outbound credentials do not own the inbound
// checks. A different chain needs an explicit configuration edit.
func compatibleAuth(current, replacement []plugins.AuthPluginConfig) bool {
	return len(current) == 0 || len(replacement) == 0 || slices.EqualFunc(current, replacement, func(a, b plugins.AuthPluginConfig) bool {
		return a.Type == b.Type
	})
}

// Preserve verification requirements by default, including new plugin
// options. The replacement owns its key source. A new header resets the
// old prefix unless the operator supplied a new one.
func preserveCallerOptions(current, replacement []plugins.AuthPluginConfig) {
	if len(current) != 1 || len(replacement) != 1 ||
		current[0].Type != replacement[0].Type || (current[0].Type != "token" && current[0].Type != "jwt" && current[0].Type != "oauth2") || replacement[0].Params == nil {
		return
	}
	params := replacement[0].Params
	newHeader := authplugins.HasParam(params, "header")
	for key, value := range current[0].Params {
		if authplugins.HasParam(params, key) || callerSourceField(key) || newHeader && strings.EqualFold(key, "prefix") {
			continue
		}
		params[key] = value
	}
}

// Never carry client credentials, assertions or trust roots to a new
// key set or introspection endpoint. To change a reference in place use rotate.
func callerSourceField(key string) bool {
	for _, field := range []string{"secrets", "jwks_url", "introspection_url", "client_id", "client_secret", "client_auth", "client_assertion", "tls_ca", "tls_cert", "tls_key"} {
		if strings.EqualFold(key, field) {
			return true
		}
	}
	return false
}

func updateIntegration(i plugins.Integration) {
	i.Name = strings.ToLower(i.Name)
	list, err := readConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	edited := len(list)
	for idx := range list {
		if strings.EqualFold(list[idx].Name, i.Name) {
			// Keep operator-defined rate limits and transport tuning.
			existing := &list[idx]
			if !compatibleAuth(existing.IncomingAuth, i.IncomingAuth) || !compatibleAuth(existing.OutgoingAuth, i.OutgoingAuth) {
				fmt.Fprintln(os.Stderr, "update would replace a custom authentication chain, edit the configuration directly")
				os.Exit(1)
			}
			// Custom trust roots belong only to their original destination.
			if existing.Destination != i.Destination {
				existing.TLSCA = i.TLSCA
			}
			existing.Name, existing.Destination = i.Name, i.Destination
			if i.CredentialSelection != "" {
				existing.CredentialSelection = i.CredentialSelection
			}
			if len(i.IncomingAuth) != 0 {
				preserveCallerOptions(existing.IncomingAuth, i.IncomingAuth)
				existing.IncomingAuth = i.IncomingAuth
			}
			if len(i.OutgoingAuth) != 0 {
				existing.OutgoingAuth = i.OutgoingAuth
			}
			edited = idx
			break
		}
	}
	if edited == len(list) {
		list = append(list, i)
	}
	if err := saveRoute(list, edited); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("integration updated")
}

func deleteIntegration(name string) bool {
	name = endpoint.IntegrationName(name)
	list, err := readConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for idx := range list {
		if strings.EqualFold(list[idx].Name, name) {
			list = append(list[:idx], list[idx+1:]...)
			if err := writeConfig(list); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("integration deleted")
			return true
		}
	}
	return false
}

func listIntegrations() {
	list, err := readConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, i := range list {
		fmt.Println(i.Name)
	}
}

type config struct {
	Integrations []plugins.Integration `yaml:"integrations"`
}

func readConfig() ([]plugins.Integration, error) {
	var cfg config
	if err := configfile.Read(*file, &cfg, true); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(cfg.Integrations))
	for _, entry := range cfg.Integrations {
		name := endpoint.IntegrationName(entry.Name)
		if name == "" || names[name] {
			return nil, fmt.Errorf("invalid or duplicate integration name")
		}
		names[name] = true
	}
	return cfg.Integrations, nil
}

func writeConfig(integrations []plugins.Integration) error {
	out, err := yaml.Marshal(config{Integrations: integrations})
	if err != nil {
		return err
	}
	return configfile.Write(*file, out)
}
