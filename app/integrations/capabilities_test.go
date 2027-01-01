package integrationplugins

import "testing"

func TestCapabilityGenerate(t *testing.T) {
	caps := AllCapabilities()
	for integ, m := range caps {
		if len(m) == 0 {
			t.Errorf("no capabilities for %s", integ)
			continue
		}
		for name, spec := range m {
			params := map[string]interface{}{}
			for _, p := range spec.Params {
				params[p] = "x"
			}
			rules, err := spec.Generate(params)
			if err != nil {
				t.Errorf("%s %s generate error: %v", integ, name, err)
				continue
			}
			if len(rules) == 0 {
				t.Errorf("%s %s returned no rules", integ, name)
			}
		}
	}
}

func TestGraphQLParameters(t *testing.T) {
	spec := GraphQLCapability("/graphql", "create_task")
	const document = "mutation Create_2 { approved }\n"
	rules, err := spec.Generate(map[string]any{"operationName": "Create_2", "query": document})
	if err != nil || len(rules) != 1 || rules[0].Path != "/graphql" {
		t.Fatalf("expected one rule on /graphql, got %v (%v)", rules, err)
	}
	rc := rules[0].Methods["POST"]
	if !rc.GraphQL || rc.Body["operationName"] != "Create_2" || rc.Body["query"] != document {
		t.Fatal("generated constraint lost the exact approved operation")
	}
	for _, params := range []map[string]any{
		{"query": " "},
		{"query": 42},
		{"query": "mutation Test { update }", "operationName": 12},
		{"query": "mutation Test { update }", "operationName": ""},
		{"query": "mutation Test { update }", "operationName": "4words"},
		{"query": "mutation Test { update }", "operationName": "two words"},
	} {
		if _, err := spec.Generate(params); err == nil {
			t.Errorf("accepted invalid GraphQL parameters: %v", params)
		}
	}
}

func TestLiteralRepositories(t *testing.T) {
	spec := GitHubIssueCapability("POST", "/*/comments")
	for _, repo := range []any{"org", "org/", "org/.", "../repo", "org/..", "org/*", "**/repo", "org/a/b", "org/%2e", "a/b ", "a/b?x", "a/b#c", "a\\b/r", 42, nil} {
		if _, err := spec.Generate(map[string]any{"repo": repo}); err == nil {
			t.Errorf("accepted repo %v", repo)
		}
	}
	const repo = "Team_1/.github"
	rules, err := spec.Generate(map[string]any{"repo": repo})
	if err != nil || len(rules) != 1 || rules[0].Path != "/repos/"+repo+"/issues/*/comments" {
		t.Fatalf("bad rule: %v, %v", rules, err)
	}
}
