package integrationplugins

import (
	"errors"
	"regexp"
	"strings"
)

var operationName = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)

// GraphQLCapability pins the operator's complete document. The caller supplies
// variables, but cannot choose a different action with the same operation name.
func GraphQLCapability(path, defaultName string) CapabilitySpec {
	return CapabilitySpec{
		Params: []string{"query", "operationName"},
		Generate: func(p map[string]any) ([]CallRule, error) {
			query, _ := p["query"].(string)
			if strings.TrimSpace(query) == "" {
				return nil, errors.New("query must be the approved GraphQL document")
			}
			name := defaultName
			if v, ok := p["operationName"]; ok {
				name, _ = v.(string)
				if !operationName.MatchString(name) {
					return nil, errors.New("invalid GraphQL operationName")
				}
			}
			return []CallRule{{
				Path: path,
				Methods: map[string]RequestConstraint{
					"POST": {
						GraphQL: true,
						Body:    map[string]any{"query": query, "operationName": name},
					},
				},
			}}, nil
		},
	}
}
