package plugins

import (
	"errors"
	"flag"
	"fmt"

	"github.com/winhowes/AuthTranslator/app/auth/plugins/token"
	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

// Each invocation gets a fresh flag set. Visit distinguishes omitted
// options from explicit empty values such as -caller-prefix="".
type presetFlags struct {
	*flag.FlagSet
	name        string
	secretFlags []string
	webhookFlag string
	caller      []AuthPluginConfig
}

func newPresetFlags(name string) *presetFlags {
	f := &presetFlags{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.StringVar(&f.name, "name", name, "integration name")
	f.secret("caller-token", "caller token reference, e.g. env:CALLER_TOKEN (default scheme Bearer)")
	f.String("caller-id", "", "caller ID for policy and signing, shared by holders of the caller token")
	f.String("caller-header", "", "read the raw caller token from this header, e.g. X-API-Key")
	f.String("caller-prefix", "", "prefix before the caller token, e.g. 'Token '")
	return f
}

func (f *presetFlags) secret(name, usage string) *string {
	f.secretFlags = append(f.secretFlags, name)
	return f.String(name, "", usage)
}

func (f *presetFlags) apiToken() *string {
	return f.secret("token", "upstream API token reference, e.g. env:API_TOKEN")
}

func (f *presetFlags) webhook(name string) *string {
	f.webhookFlag = name
	return f.secret(name, "webhook signing secret reference instead of -caller-token")
}

func (f *presetFlags) parse(args []string) error {
	if err := ParseFlags(f.FlagSet, args); err != nil {
		return err
	}
	values := make(map[string]string)
	f.Visit(func(opt *flag.Flag) { values[opt.Name] = opt.Value.String() })
	for _, name := range f.secretFlags {
		if ref, set := values[name]; set {
			if err := secrets.ValidateSecret(ref); err != nil {
				return fmt.Errorf("-%s requires a secret reference such as env:NAME (%w)", name, err)
			}
		}
	}

	ref, hasToken := values["caller-token"]
	if f.webhookFlag != "" {
		if _, hasWebhook := values[f.webhookFlag]; hasWebhook == hasToken {
			return fmt.Errorf("choose -caller-token for API calls or -%s for signed webhooks", f.webhookFlag)
		}
	}

	params := make(map[string]any)
	for option, field := range map[string]string{"caller-id": "caller_id", "caller-header": "header", "caller-prefix": "prefix"} {
		if value, set := values[option]; set {
			params[field] = value
		}
	}
	if !hasToken {
		if len(params) != 0 {
			return errors.New("-caller-id, -caller-header and -caller-prefix require -caller-token")
		}
		return nil
	}
	params["secrets"] = []string{ref}
	if _, err := (&token.TokenAuth{}).ParseParams(params); err != nil {
		return fmt.Errorf("invalid caller token settings: %w", err)
	}
	f.caller = []AuthPluginConfig{{Type: "token", Params: params}}
	return nil
}

// For a webhook preset, parse has already selected exactly one verifier.
// A preset without caller flags retains its original authentication.
func (f *presetFlags) build(i Integration, err error) (Integration, error) {
	if err != nil {
		return Integration{}, err
	}
	if f.caller != nil {
		i.IncomingAuth = f.caller
	}
	return i, nil
}

func tokenPreset(name, destination, tokenRef, prefix string) Integration {
	return Integration{
		Name:         name,
		Destination:  destination,
		InRateLimit:  100,
		OutRateLimit: 100,
		OutgoingAuth: []AuthPluginConfig{{
			Type: "token",
			Params: map[string]any{
				"secrets": []string{tokenRef},
				"header":  "Authorization",
				"prefix":  prefix,
			},
		}},
	}
}

func tokenBuilder(preset string, makeIntegration func(name, token string) Integration) Builder {
	return func(args []string) (Integration, error) {
		f := newPresetFlags(preset)
		ref := f.apiToken()
		if err := f.parse(args); err != nil {
			return Integration{}, err
		}
		if *ref == "" {
			return Integration{}, errors.New("-token is required")
		}
		return f.build(makeIntegration(f.name, *ref), nil)
	}
}

func tenantBuilder(preset, domainHelp string, makeIntegration func(name, domain, token string) (Integration, error)) Builder {
	return func(args []string) (Integration, error) {
		f := newPresetFlags(preset)
		domain := f.String("domain", "", domainHelp)
		ref := f.apiToken()
		if err := f.parse(args); err != nil {
			return Integration{}, err
		}
		if *ref == "" || *domain == "" {
			return Integration{}, errors.New("-token and -domain are required")
		}
		return f.build(makeIntegration(f.name, *domain, *ref))
	}
}

func atlassianBuilder(preset string, makeIntegration func(name, token, domain, cloudID string) (Integration, error)) Builder {
	return func(args []string) (Integration, error) {
		f := newPresetFlags(preset)
		domain := f.String("domain", "", "custom site hostname or HTTPS origin")
		cloudID := f.String("cloud-id", "", "Atlassian Cloud site ID")
		ref := f.apiToken()
		if err := f.parse(args); err != nil {
			return Integration{}, err
		}
		if *ref == "" {
			return Integration{}, errors.New("-token is required")
		}
		return f.build(makeIntegration(f.name, *ref, *domain, *cloudID))
	}
}
