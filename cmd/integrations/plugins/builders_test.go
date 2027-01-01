package plugins

import (
	"reflect"
	"strings"
	"testing"
)

func TestBuilders(t *testing.T) {
	must := func(i Integration, err error) Integration {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	tests := []struct {
		name string
		args []string
		want Integration
	}{
		{"asana", []string{"-name", "a", "-token", "tok"}, Asana("a", "tok")},
		{"github", []string{"-name", "gh", "-token", "tok", "-webhook-secret", "sec"}, GitHub("gh", "tok", "sec")},
		{"ghe", []string{"-name", "ghe1", "-domain", "corp.example.com", "-token", "tok", "-webhook-secret", "sec"}, must(GitHubEnterprise("ghe1", "corp.example.com", "tok", "sec"))},
		{"gitlab", []string{"-name", "gl", "-token", "tok"}, GitLab("gl", "tok")},
		{"jira", []string{"-name", "j1", "-token", "tok", "-cloud-id", "test-site"}, must(Jira("j1", "tok", "", "test-site"))},
		{"jira", []string{"-name", "j2", "-domain", "jira.example.com", "-token", "tok"}, must(Jira("j2", "tok", "jira.example.com", ""))},
		{"confluence", []string{"-name", "c1", "-token", "tok", "-cloud-id", "test-site"}, must(Confluence("c1", "tok", "", "test-site"))},
		{"confluence", []string{"-name", "c2", "-domain", "confluence.example.com", "-token", "tok"}, must(Confluence("c2", "tok", "confluence.example.com", ""))},
		{"datadog", []string{"-name", "dd", "-api-key", "ak", "-app-key", "app"}, Datadog("dd", "ak", "app")},
		{"linear", []string{"-name", "lin", "-token", "tok"}, Linear("lin", "tok")},
		{"monday", []string{"-name", "mon", "-token", "tok"}, Monday("mon", "tok")},
		{"okta", []string{"-name", "ok", "-domain", "okta.example.com", "-token", "tok"}, must(Okta("ok", "okta.example.com", "tok"))},
		{"sendgrid", []string{"-name", "sg", "-token", "tok"}, SendGrid("sg", "tok")},
		{"trufflehog", []string{"-name", "th", "-token", "tok"}, TruffleHog("th", "tok")},
		{"servicenow", []string{"-name", "sn", "-domain", "sn.example.com", "-token", "tok"}, must(ServiceNow("sn", "sn.example.com", "tok"))},
		{"slack", []string{"-name", "sl", "-token", "tok", "-signing-secret", "sec"}, Slack("sl", "tok", "sec")},
		{"stripe", []string{"-name", "st", "-token", "tok"}, Stripe("st", "tok")},
		{"twilio", []string{"-name", "tw", "-token", "tok"}, Twilio("tw", "tok")},
		{"workday", []string{"-name", "wd", "-domain", "work.example.com", "-token", "tok"}, must(Workday("wd", "work.example.com", "tok"))},
		{"openai", []string{"-name", "oa", "-token", "tok"}, OpenAI("oa", "tok")},
		{"pagerduty", []string{"-name", "pd", "-token", "tok"}, PagerDuty("pd", "tok")},
		{"zendesk", []string{"-name", "zd", "-domain", "zd.example.com", "-token", "tok"}, must(Zendesk("zd", "zd.example.com", "tok"))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := Get(tt.name)
			if b == nil {
				t.Fatalf("builder %s not registered", tt.name)
			}
			got, err := b(tt.args)
			if err != nil {
				t.Fatalf("builder returned error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("builder %s output mismatch\n got: %#v\nwant: %#v", tt.name, got, tt.want)
			}
		})
	}
}

func TestBuilderErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"asana", []string{}},
		{"ghe", []string{"-domain", "d", "-token", "t"}},
		{"confluence", []string{}},
		{"slack", []string{"-token", "t"}},
		{"twilio", []string{}},
		{"workday", []string{"-token", "t"}},
		{"github", []string{"-token", "t"}},
		{"gitlab", []string{}},
		{"openai", []string{}},
		{"sendgrid", []string{}},
		{"servicenow", []string{}},
		{"monday", []string{}},
		{"jira", []string{}},
		{"okta", []string{"-token", "t"}},
		{"linear", []string{}},
		{"linear", []string{"-api-key", "env:KEY", "-token", "env:OAUTH"}},
		{"datadog", []string{}},
		{"stripe", []string{}},
		{"trufflehog", []string{}},
		{"zendesk", []string{}},
		{"pagerduty", []string{}},
	}
	for _, tt := range tests {
		b := Get(tt.name)
		if b == nil {
			t.Fatalf("builder %s not registered", tt.name)
		}
		if _, err := b(tt.args); err == nil {
			t.Errorf("%s: expected error for args %v", tt.name, tt.args)
		} else if tt.name == "slack" && err.Error() != "-token and -signing-secret are required" {
			t.Errorf("unexpected slack error: %v", err)
		}
	}

	if Get("nonexistent") != nil {
		t.Errorf("expected nil builder for unknown plugin")
	}
}

func TestTenantDomainIntegrations(t *testing.T) {
	serviceNow, err := ServiceNow("sn", "sn.example.com/", "tok")
	if err != nil || serviceNow.Destination != "https://sn.example.com" {
		t.Fatalf("unexpected ServiceNow destination: %s", serviceNow.Destination)
	}
	zendesk, err := Zendesk("zd", "https://zd.example.com/", "tok")
	if err != nil || zendesk.Destination != "https://zd.example.com" {
		t.Fatalf("unexpected Zendesk destination: %s", zendesk.Destination)
	}
}

func TestBuilderParseError(t *testing.T) {
	names := []string{
		"asana", "confluence", "datadog", "ghe", "github", "gitlab", "jira",
		"linear", "monday", "okta", "openai", "pagerduty", "sendgrid", "servicenow",
		"slack", "stripe", "trufflehog", "twilio", "workday", "zendesk",
	}
	for _, name := range names {
		b := Get(name)
		if b == nil {
			t.Fatalf("%s builder missing", name)
		}
		if _, err := b([]string{"-bogus"}); err == nil {
			t.Fatalf("%s: expected parse error", name)
		}
	}
}

func TestLinearPersonalKey(t *testing.T) {
	i, err := Get("linear")([]string{"-api-key", "env:KEY"})
	if err != nil {
		t.Fatal(err)
	}
	p := i.OutgoingAuth[0].Params
	if _, hasPrefix := p["prefix"]; hasPrefix || p["header"] != "Authorization" || p["secrets"].([]string)[0] != "env:KEY" {
		t.Fatal("personal key should be used verbatim")
	}
}

func TestTenantPresetOrigins(t *testing.T) {
	for _, tc := range []struct{ name, path, prefix string }{
		{"jira", "", "Bearer "}, {"confluence", "", "Bearer "}, {"ghe", "/api/v3", "token "},
		{"okta", "", "SSWS "}, {"servicenow", "", "Bearer "}, {"workday", "/api", "Bearer "}, {"zendesk", "", "Bearer "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := func(domain string) (Integration, error) {
				args := []string{"-domain", domain, "-token", "env:TOKEN"}
				if tc.name == "ghe" {
					args = append(args, "-webhook-secret", "env:HOOK")
				}
				return Get(tc.name)(args)
			}
			for _, domain := range []string{"tenant.example.org:8443", "https://tenant.example.org:8443/"} {
				i, err := build(domain)
				if err != nil {
					t.Fatal(err)
				}
				if i.Destination != "https://tenant.example.org:8443"+tc.path || len(i.OutgoingAuth) != 1 || i.OutgoingAuth[0].Params["prefix"] != tc.prefix {
					t.Errorf("incorrect preset for %s", domain)
				}
				if tc.name == "ghe" && (len(i.IncomingAuth) != 1 || i.IncomingAuth[0].Type != "github_signature") {
					t.Fatal("lost webhook verification")
				}
			}
			for _, bad := range []string{"http://tenant.example.org", "https://PRIVATE@tenant.example.org", "tenant.example.org?key=PRIVATE", "tenant.example.org#PRIVATE", "https://tenant.example.org/PRIVATE", "https://tenant.example.org:PRIVATE", "tenant.example.org:0", "*.example.org", "tenant..example.org", "https://", "tenant.example.org/%2F", "https://https://tenant.example.org", "[fe80::1%25zone]"} {
				if i, err := build(bad); err == nil || strings.Contains(err.Error(), "PRIVATE") || i.Destination != "" {
					t.Errorf("bad origin produced a preset or leaked details for %s", bad)
				}
			}
		})
	}
}

func TestAtlassianCloudSelection(t *testing.T) {
	for _, name := range []string{"jira", "confluence"} {
		for _, extra := range [][]string{nil, {"-domain", "api.atlassian.com"}, {"-domain", "https://API.ATLASSIAN.COM:443/"}, {"-domain", "tenant.example.org", "-cloud-id", "123"}, {"-cloud-id", "../other"}, {"-cloud-id", "123?key=test"}, {"-cloud-id", "test%2Fdata"}} {
			if _, err := Get(name)(append([]string{"-token", "env:TOKEN"}, extra...)); err == nil {
				t.Errorf("accepted %s options %v", name, extra)
			}
		}
	}
}
