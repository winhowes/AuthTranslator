package authplugins

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// ParseParams decodes the map into the provided struct type while
// disallowing unknown fields. Preserve numbers in untyped values such as
// JWT claims so large identifiers survive decoding and signing unchanged.
func ParseParams[T any](m map[string]interface{}) (*T, error) {
	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var cfg T
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := ValidateParamNames(m); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateParamNames checks a typed options object after unknown fields
// have been rejected. encoding/json accepts case-insensitive field names,
// so two spellings can silently overwrite the same option. Only compare
// the small set of struct fields, never user-defined claim or form names.
func ValidateParamNames[V any](params map[string]V) error {
	seen := make([]string, 0, len(params))
	for name := range params {
		for _, other := range seen {
			if strings.EqualFold(name, other) {
				return errors.New("duplicate authentication option")
			}
		}
		seen = append(seen, name)
	}
	return nil
}

// HasParam applies the same name matching as the parameter decoder.
func HasParam(params map[string]any, name string) bool {
	for key := range params {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}
