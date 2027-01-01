package gitlab

import (
	"errors"
	"fmt"
	"strconv"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

func init() {
	integrationplugins.RegisterCapability("gitlab", "comment", issueCapability("POST", "/*/notes"))
	integrationplugins.RegisterCapability("gitlab", "create_issue", issueCapability("POST", ""))
	integrationplugins.RegisterCapability("gitlab", "update_issue", issueCapability("PUT", "/*"))
}

// A project ID identifies one path segment on both sides of URL decoding.
func issueCapability(method, suffix string) integrationplugins.CapabilitySpec {
	return integrationplugins.CapabilitySpec{
		Params: []string{"project"},
		Generate: func(p map[string]any) ([]integrationplugins.CallRule, error) {
			var project string
			switch id := p["project"].(type) {
			case string, int, int64, uint64:
				project = fmt.Sprint(id)
			}
			n, err := strconv.ParseInt(project, 10, 64)
			if err != nil || n <= 0 || strconv.FormatInt(n, 10) != project {
				return nil, errors.New("project must be a positive decimal GitLab project ID")
			}
			return []integrationplugins.CallRule{{
				Path:    "/api/v4/projects/" + project + "/issues" + suffix,
				Methods: map[string]integrationplugins.RequestConstraint{method: {}},
			}}, nil
		},
	}
}
