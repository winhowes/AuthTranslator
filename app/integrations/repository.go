package integrationplugins

import (
	"errors"
	"regexp"
	"strings"
)

var repoPart = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

// GitHubIssueCapability shares the same literal owner/repository check
// across GitHub and GitHub Enterprise. Only the preset supplies wildcards.
func GitHubIssueCapability(method, suffix string) CapabilitySpec {
	return CapabilitySpec{
		Params: []string{"repo"},
		Generate: func(p map[string]any) ([]CallRule, error) {
			repo, _ := p["repo"].(string)
			owner, name, _ := strings.Cut(repo, "/")
			for _, part := range []string{owner, name} {
				if !repoPart.MatchString(part) || part == "." || part == ".." {
					return nil, errors.New("repo must be a literal owner/repository pair")
				}
			}
			return []CallRule{{
				Path:    "/repos/" + repo + "/issues" + suffix,
				Methods: map[string]RequestConstraint{method: {}},
			}}, nil
		},
	}
}
