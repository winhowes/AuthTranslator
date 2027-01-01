package plugins

import (
	"errors"
	"flag"
	"fmt"

	"github.com/winhowes/AuthTranslator/app/secrets"
	_ "github.com/winhowes/AuthTranslator/app/secrets/plugins"
)

// Each invocation gets a fresh flag set. Visit distinguishes omitted
// options from explicit empty values such as -caller-prefix="".
type presetFlags struct {
	*flag.FlagSet
	name               string
	secretFlags        []string
	credentials        []*credentialFlag
	selection          string
	webhookFlag        string
	webSocketOrigins   []string
	callerScopes       []string
	callerRequirements []string
	caller             []AuthPluginConfig
}

func newPresetFlags(name string) *presetFlags {
	f := &presetFlags{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.Usage = f.usage
	f.StringVar(&f.name, "name", name, "integration name (default "+name+")")
	f.callerFlags()
	return f
}

func (f *presetFlags) secret(name, usage string) *string {
	f.secretFlags = append(f.secretFlags, name)
	return f.String(name, "", usage)
}

func (f *presetFlags) apiToken() *string {
	return f.credential(0, "token", "upstream API token reference, e.g. env:API_TOKEN")
}

func checkReference(name, ref string) error {
	if err := secrets.ValidateSecret(ref); err != nil {
		return fmt.Errorf("-%s requires a secret reference such as env:NAME (%w)", name, err)
	}
	return nil
}

func (f *presetFlags) webhook(name string) *string {
	f.webhookFlag = name
	return f.secret(name, "webhook signing secret reference instead of caller credentials")
}

func (f *presetFlags) parse(args []string) error {
	if err := ParseFlags(f.FlagSet, args); err != nil {
		return err
	}
	values := make(map[string]string)
	f.Visit(func(opt *flag.Flag) { values[opt.Name] = opt.Value.String() })
	for _, name := range f.secretFlags {
		if ref, set := values[name]; set {
			if err := checkReference(name, ref); err != nil {
				return err
			}
		}
	}

	// Validate after parsing. flag.Func errors include the raw argument.
	for _, option := range f.credentials {
		for _, ref := range option.refs {
			if err := checkReference(option.name, ref); err != nil {
				return err
			}
		}
	}
	if _, set := values["credential-selection"]; set && !secrets.ValidSelection(f.selection) {
		return errors.New("-credential-selection must be random, round_robin, sticky or sticky_header")
	}
	return f.configureCaller(values)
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
	i.CredentialSelection = f.selection
	for _, option := range f.credentials {
		if len(option.refs) > 1 {
			i.OutgoingAuth[option.step].Params["secrets"] = option.refs
		}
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
