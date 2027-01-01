package plugins

import "testing"

func TestJiraCloudIntegration(t *testing.T) {
	i, err := Jira("j", "tok", "", "site-id")
	if err != nil || i.Destination != "https://api.atlassian.com/ex/jira/site-id" {
		t.Fatalf("unexpected destination: %s", i.Destination)
	}
	if pref := i.OutgoingAuth[0].Params["prefix"]; pref != "Bearer " {
		t.Fatalf("unexpected prefix: %v", pref)
	}
}

func TestConfluenceCloudIntegration(t *testing.T) {
	i, err := Confluence("c", "tok", "", "site-id")
	if err != nil || i.Destination != "https://api.atlassian.com/ex/confluence/site-id" {
		t.Fatalf("unexpected destination: %s", i.Destination)
	}
	if pref := i.OutgoingAuth[0].Params["prefix"]; pref != "Bearer " {
		t.Fatalf("unexpected prefix: %v", pref)
	}
}
