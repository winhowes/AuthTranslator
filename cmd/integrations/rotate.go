package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/winhowes/AuthTranslator/app/secrets"
	"github.com/winhowes/AuthTranslator/cmd/integrations/plugins"
	"github.com/winhowes/AuthTranslator/internal/endpoint"
)

// Rotate exact references in a single integration. Never rebuild a preset
// or load credentials in the editor.
func rotate(args []string) error {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	name := fs.String("name", "", "existing integration name")
	from := fs.String("from", "", "current authentication secret reference, e.g. env:OLD_TOKEN")
	to := fs.String("to", "", "replacement reference, e.g. env:NEW_TOKEN")
	if err := plugins.ParseFlags(fs, args); err != nil {
		return err
	}
	target := endpoint.IntegrationName(*name)
	if target == "" {
		return errors.New("rotate requires a valid -name")
	}
	if secrets.ValidateSecret(*from) != nil || secrets.ValidateSecret(*to) != nil || *from == *to {
		return errors.New("rotate requires distinct secret references for -from and -to, e.g. env:OLD_TOKEN and env:NEW_TOKEN")
	}
	list, err := readConfig()
	if err != nil {
		return err
	}
	for _, route := range list {
		if endpoint.IntegrationName(route.Name) != target {
			continue
		}
		change := referenceChange{from: *from, to: *to}
		change.apply(route.IncomingAuth)
		change.apply(route.OutgoingAuth)
		if change.count == 0 {
			return errors.New("no matching authentication secret reference on this integration")
		}
		if err := writeConfig(list); err != nil {
			return err
		}
		noun := "reference"
		if change.count != 1 {
			noun = "references"
		}
		fmt.Printf("Updated %d secret %s on %s\n", change.count, noun, target)
		return nil
	}
	return errors.New("integration not found")
}

type referenceChange struct {
	from, to string
	count    int
}

// Inspect only credential fields. The same text in a claim, audience,
// extra parameter, caller ID or header is application data.
func (c *referenceChange) apply(steps []plugins.AuthPluginConfig) {
	for _, step := range steps {
		for field, value := range step.Params {
			name := strings.ToLower(field)
			switch {
			case name == "secrets":
				c.replaceList(value)
			case step.Type == "oauth2" && (name == "assertion" || name == "client_assertion"):
				assertion, _ := value.(map[string]any)
				for key, refs := range assertion {
					if strings.EqualFold(key, "secrets") {
						c.replaceList(refs)
					}
				}
			case credentialField(step.Type, name) && value == c.from:
				step.Params[field] = c.to
				c.count++
			}
		}
	}
}

func credentialField(plugin, field string) bool {
	if (plugin == "jwt" || plugin == "oauth2") && (field == "tls_ca" || field == "tls_cert" || field == "tls_key") {
		return true
	}
	switch plugin {
	case "oauth2":
		return field == "client_secret" || field == "refresh_token" || field == "subject_token" || field == "actor_token"
	case "mtls":
		return field == "cert" || field == "key"
	case "find_replace":
		return field == "find_secret" || field == "replace_secret"
	default:
		return false
	}
}

// Sequences inside an untyped YAML parameter map decode as []any.
func (c *referenceChange) replaceList(value any) {
	refs, _ := value.([]any)
	for index, ref := range refs {
		if ref == c.from {
			refs[index] = c.to
			c.count++
		}
	}
}
