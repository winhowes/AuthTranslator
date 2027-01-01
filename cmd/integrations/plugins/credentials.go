package plugins

import (
	"fmt"

	"github.com/winhowes/AuthTranslator/app/auth"
	"github.com/winhowes/AuthTranslator/app/secrets"
)

// Each flag owns the ordered secret list of one upstream step. Presets
// still describe their headers and destinations using the first entry.
type credentialFlag struct {
	name string
	step int
	refs []string
}

func (f *presetFlags) credential(step int, name, usage string) *string {
	if len(f.credentials) == 0 {
		f.StringVar(&f.selection, "credential-selection", "", "random (default), round_robin, sticky (caller ID) or sticky_header (X-AT-Affinity)")
	}
	opt := &credentialFlag{name: name, step: step}
	f.credentials = append(f.credentials, opt)
	var first string
	f.Func(name, usage+" (repeatable)", func(value string) error {
		if len(opt.refs) == 0 {
			first = value
		}
		opt.refs = append(opt.refs, value)
		return nil
	})
	return &first
}

// Validate the assembled route, including a selection policy kept by
// update. Use the plugin's typed list for both YAML and generated values.
func (i Integration) validateSelection() error {
	if i.CredentialSelection == "" || i.CredentialSelection == secrets.Random {
		return nil
	}
	var lists [][]string
	for _, step := range i.OutgoingAuth {
		p := authplugins.GetOutgoing(step.Type)
		if p == nil || !authplugins.HasParam(step.Params, "secrets") {
			continue
		}
		cfg, err := p.ParseParams(step.Params)
		if err != nil {
			return fmt.Errorf("check the outgoing %s credentials", step.Type)
		}
		if writer, ok := cfg.(authplugins.FieldWriter); ok {
			if refs := writer.OutgoingFields().CredentialRefs; len(refs) > 0 {
				lists = append(lists, refs)
			}
		}
	}
	_, err := secrets.NewPool(i.Name, i.CredentialSelection, lists)
	return err
}
