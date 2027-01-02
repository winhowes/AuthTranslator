package configfile

// FieldValues lets an exact header or query constraint be a single string
// or a list. Both forms produce the same policy, including duplicate checks.
type FieldValues map[string][]string

func (f *FieldValues) UnmarshalYAML(load func(any) error) error {
	var raw map[string]fieldValues
	if err := load(&raw); err != nil {
		return err
	}
	out := make(FieldValues, len(raw))
	for name, values := range raw {
		out[name] = values
	}
	*f = out
	return nil
}

type fieldValues []string

func (v *fieldValues) UnmarshalYAML(load func(any) error) error {
	var one string
	if err := load(&one); err == nil {
		*v = []string{one}
		return nil
	}
	return load((*[]string)(v))
}
