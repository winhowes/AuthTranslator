package plugins

import (
	"bytes"
	"flag"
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
		{"asana", []string{"-name", "a", "-token", "env:TOK"}, Asana("a", "env:TOK")},
		{"github", []string{"-name", "gh", "-token", "env:TOK", "-webhook-secret", "env:SEC"}, GitHub("gh", "env:TOK", "env:SEC")},
		{"ghe", []string{"-name", "ghe1", "-domain", "corp.example.com", "-token", "env:TOK", "-webhook-secret", "env:SEC"}, must(GitHubEnterprise("ghe1", "corp.example.com", "env:TOK", "env:SEC"))},
		{"gitlab", []string{"-name", "gl", "-token", "env:TOK"}, GitLab("gl", "env:TOK")},
		{"jira", []string{"-name", "j1", "-token", "env:TOK", "-cloud-id", "test-site"}, must(Jira("j1", "env:TOK", "", "test-site"))},
		{"jira", []string{"-name", "j2", "-domain", "jira.example.com", "-token", "env:TOK"}, must(Jira("j2", "env:TOK", "jira.example.com", ""))},
		{"confluence", []string{"-name", "c1", "-token", "env:TOK", "-cloud-id", "test-site"}, must(Confluence("c1", "env:TOK", "", "test-site"))},
		{"confluence", []string{"-name", "c2", "-domain", "confluence.example.com", "-token", "env:TOK"}, must(Confluence("c2", "env:TOK", "confluence.example.com", ""))},
		{"datadog", []string{"-name", "dd", "-api-key", "env:AK", "-app-key", "env:APP"}, Datadog("dd", "env:AK", "env:APP")},
		{"linear", []string{"-name", "lin", "-token", "env:TOK"}, Linear("lin", "env:TOK")},
		{"monday", []string{"-name", "mon", "-token", "env:TOK"}, Monday("mon", "env:TOK")},
		{"okta", []string{"-name", "ok", "-domain", "okta.example.com", "-token", "env:TOK"}, must(Okta("ok", "okta.example.com", "env:TOK"))},
		{"sendgrid", []string{"-name", "sg", "-token", "env:TOK"}, SendGrid("sg", "env:TOK")},
		{"trufflehog", []string{"-name", "th", "-token", "env:TOK"}, TruffleHog("th", "env:TOK")},
		{"servicenow", []string{"-name", "sn", "-domain", "sn.example.com", "-token", "env:TOK"}, must(ServiceNow("sn", "sn.example.com", "env:TOK"))},
		{"slack", []string{"-name", "sl", "-token", "env:TOK", "-signing-secret", "env:SEC"}, Slack("sl", "env:TOK", "env:SEC")},
		{"stripe", []string{"-name", "st", "-token", "env:TOK"}, Stripe("st", "env:TOK")},
		{"twilio", []string{"-name", "tw", "-token", "env:TOK"}, Twilio("tw", "env:TOK")},
		{"workday", []string{"-name", "wd", "-domain", "work.example.com", "-token", "env:TOK"}, must(Workday("wd", "work.example.com", "env:TOK"))},
		{"openai", []string{"-name", "oa", "-token", "env:TOK"}, OpenAI("oa", "env:TOK")},
		{"pagerduty", []string{"-name", "pd", "-token", "env:TOK"}, PagerDuty("pd", "env:TOK")},
		{"zendesk", []string{"-name", "zd", "-domain", "zd.example.com", "-token", "env:TOK"}, must(Zendesk("zd", "zd.example.com", "env:TOK"))},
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
		{"ghe", []string{"-domain", "d", "-token", "env:T"}},
		{"confluence", []string{}},
		{"slack", []string{"-token", "env:T"}},
		{"twilio", []string{}},
		{"workday", []string{"-token", "env:T"}},
		{"github", []string{"-token", "env:T"}},
		{"gitlab", []string{}},
		{"openai", []string{}},
		{"sendgrid", []string{}},
		{"servicenow", []string{}},
		{"monday", []string{}},
		{"jira", []string{}},
		{"okta", []string{"-token", "env:T"}},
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
		} else if tt.name == "slack" && !strings.Contains(err.Error(), "-caller-token") {
			t.Errorf("unexpected slack error: %v", err)
		}
	}

	if Get("nonexistent") != nil {
		t.Errorf("expected nil builder for unknown plugin")
	}
}

func TestTenantDomainIntegrations(t *testing.T) {
	serviceNow, err := ServiceNow("sn", "sn.example.com/", "env:TOK")
	if err != nil || serviceNow.Destination != "https://sn.example.com" {
		t.Fatalf("unexpected ServiceNow destination: %s", serviceNow.Destination)
	}
	zendesk, err := Zendesk("zd", "https://zd.example.com/", "env:TOK")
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

func TestPresetCallerFlags(t *testing.T) {
	for _, tc := range []struct {
		preset string
		args   []string
		params map[string]any
	}{
		{"slack", []string{"-token", "env:UP", "-caller-id", "reports"}, map[string]any{"caller_id": "reports"}},
		{"github", []string{"-token=env:UP", "-caller-header=X-Key"}, map[string]any{"header": "X-Key"}},
		{"ghe", []string{"-domain", "gh.example.org", "-token", "env:UP", "-caller-prefix="}, map[string]any{"prefix": ""}},
		{"gdrive", nil, map[string]any{}},
		{"asana", []string{"-token", "env:UP", "-caller-prefix", "Token "}, map[string]any{"prefix": "Token "}},
		{"jira", []string{"-cloud-id", "org", "-token", "env:UP"}, map[string]any{}},
		{"linear", []string{"-api-key", "env:KEY"}, map[string]any{}},
		{"okta", []string{"-domain", "org.example.org", "-token", "env:UP"}, map[string]any{}},
		{"datadog", []string{"-api-key", "env:KEY", "-app-key", "env:APP"}, map[string]any{}},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			i, err := Get(tc.preset)(append([]string{"-caller-token", "env:CALLER"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			tc.params["secrets"] = []string{"env:CALLER"}
			want := []AuthPluginConfig{{Type: "token", Params: tc.params}}
			if !reflect.DeepEqual(i.IncomingAuth, want) || len(i.OutgoingAuth) == 0 {
				t.Fatalf("unexpected preset %#v", i)
			}
			for _, step := range i.OutgoingAuth {
				if reflect.DeepEqual(step.Params["secrets"], tc.params["secrets"]) {
					t.Fatal("sent caller credential upstream")
				}
			}
		})
	}
}

func TestPresetFlagMistakes(t *testing.T) {
	for _, tc := range []struct {
		preset string
		args   []string
		hint   string
	}{
		{"ghe", []string{"-caller-token", "env:AUTH", "-token", "env:UP"}, "-domain"},
		{"github", []string{"-caller-token", "env:AUTH"}, "-token"},
		{"slack", []string{"-signing-secret", "env:SIGN"}, "-token"},
		{"slack", []string{"-signing-secret", "env:SIGN", "-caller-token", "env:AUTH", "-token", "env:UP"}, "choose"},
		{"datadog", []string{"-api-key", "env:KEY", "-app-key", "PRIVATE"}, "-app-key"},
		{"openai", []string{"-token", "PRIVATE"}, "env:NAME"},
		{"gdrive", []string{"-caller-token", "bad:PRIVATE"}, "-caller-token"},
		{"gdrive", []string{"-caller-token="}, "-caller-token"},
		{"gdrive", []string{"-caller-token", "env:T", "-caller-jwt-key", "env:KEY"}, "choose"},
		{"gdrive", []string{"-caller-jwt-key", "env:KEY", "-caller-jwks-url", "https://id.example/keys"}, "choose"},
		{"gdrive", []string{"-caller-jwks-url", "https://id.example/keys", "-caller-token", "env:T"}, "choose"},
		{"gdrive", []string{"-caller-jwks-url", "https://id.example/keys", "-caller-algorithm", "RS256"}, "issuer"},
		{"gdrive", []string{"-caller-jwks-url", "https://PRIVATE@id.example/keys", "-caller-algorithm", "RS256", "-caller-issuer", "example", "-caller-audience", "proxy"}, "jwks_url"},
		{"gdrive", []string{"-caller-jwt-key", "PRIVATE"}, "-caller-jwt-key"},
		{"gdrive", []string{"-caller-jwt-key", "env:KEY"}, "-caller-algorithm"},
		{"gdrive", []string{"-caller-jwt-key", "env:KEY", "-caller-algorithm", "PRIVATE"}, "algorithm"},
		{"gdrive", []string{"-caller-jwt-key", "env:KEY", "-caller-id", "PRIVATE"}, "-caller-id"},
		{"gdrive", []string{"-caller-audience", "PRIVATE"}, "-caller-jwt-key"},
		{"slack", []string{"-caller-jwt-key", "env:KEY", "-signing-secret", "env:HOOK"}, "choose"},
		{"gdrive", []string{"-caller-prefix="}, "-caller-token"},
		{"gdrive", []string{"-caller-header", "X-Auth"}, "-caller-token"},
		{"gdrive", []string{"-caller-id", "reports"}, "-caller-token"},
		{"gdrive", []string{"-caller-token", "env:AUTH", "-caller-id", "*"}, "caller_id"},
		{"gdrive", []string{"-caller-token", "env:AUTH", "-caller-header", "bad name"}, "header"},
		{"gdrive", []string{"-caller-token", "env:AUTH", "-caller-prefix", "PRIVATE\n"}, "prefix"},
	} {
		i, err := Get(tc.preset)(tc.args)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || !strings.Contains(err.Error(), tc.hint) || i.Name != "" {
			t.Errorf("expected redacted %s hint for %s, got %v", tc.hint, tc.preset, err)
		}
	}
}

func TestCustomAPI(t *testing.T) {
	for _, tc := range []struct {
		command, destination string
		flags                []string
		want                 map[string]any
	}{
		{"token", "http://localhost:8080/v1", []string{"-token", "env:KEY"}, map[string]any{"secrets": []string{"env:KEY"}}},
		{"token", "wss://events.example.org/connect?mode=live", []string{"-token=file:/token", "-header", "X-API-Key", "-prefix="}, map[string]any{"secrets": []string{"file:/token"}, "header": "X-API-Key", "prefix": ""}},
		{"jwt", "ws://[::1]:8000", []string{"-signing-key", "env:KEY"}, map[string]any{"secrets": []string{"env:KEY"}}},
		{"jwt", "https://reports.example.org", []string{"-algorithm", "RS256", "-signing-key", "file:/key.pem", "-issuer", "gateway", "-key-id", "2027", "-audience", "reports", "-subject-from-caller", "-ttl", "2m"}, map[string]any{
			"secrets": []string{"file:/key.pem"}, "algorithm": "RS256", "issuer": "gateway", "key_id": "2027", "audience": "reports", "subject_from_caller": true, "ttl": "2m",
		}},
		{"oauth2", "https://orders.example.org/v1", []string{"-token-url", "https://id.example.org/token", "-client-id", "orders", "-client-secret", "env:SECRET", "-client-auth", "basic", "-scope", "orders.read orders.write", "-resource", "https://orders.example.org", "-audience", "primary"}, map[string]any{
			"token_url": "https://id.example.org/token", "client_id": "orders", "client_secret": "env:SECRET", "client_auth": "basic", "scope": "orders.read orders.write", "resource": "https://orders.example.org", "audience": "primary",
		}},
		{"jwt", "https://reports.example.org", []string{"-signing-key", "env:KEY", "-audience", "api", "-audience=viewer"}, map[string]any{
			"secrets": []string{"env:KEY"}, "audience": []string{"api", "viewer"},
		}},
		{"oauth2", "https://orders.example.org", []string{"-token-url", "https://id.example.org/token", "-client-id", "orders", "-client-secret", "env:SECRET", "-scope", "one two", "-scope", "three", "-resource", "urn:example:orders", "-resource=https://orders.example.org", "-audience", "one", "-audience", "two", "-audience=three"}, map[string]any{
			"token_url": "https://id.example.org/token", "client_id": "orders", "client_secret": "env:SECRET", "scope": "one two three", "resource": []string{"urn:example:orders", "https://orders.example.org"}, "audience": []string{"one", "two", "three"},
		}},
		{"oauth2", "https://reports.example.org", []string{"-token-url", "https://id.example.org/token", "-client-id", "worker", "-tls-ca", "file:/id-roots.pem", "-tls-cert", "env:CERT", "-tls-key", "env:KEY"}, map[string]any{
			"token_url": "https://id.example.org/token", "client_id": "worker", "tls_ca": "file:/id-roots.pem", "tls_cert": "env:CERT", "tls_key": "env:KEY",
		}},
		{"oauth2", "https://*.example.org", []string{"-token-url", "https://id.example.org/token", "-refresh-token", "file:/grant", "-client-auth", "none"}, map[string]any{"token_url": "https://id.example.org/token", "refresh_token": "file:/grant", "client_auth": "none"}},
	} {
		t.Run(tc.command, func(t *testing.T) {
			args := []string{"-name", "api", "-destination", tc.destination, "-caller-token", "env:CALLER", "-caller-id", "bot"}
			got, err := Get(tc.command)(append(args, tc.flags...))
			if err != nil {
				t.Fatal(err)
			}
			want := Integration{Name: "api", Destination: tc.destination,
				IncomingAuth: []AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": []string{"env:CALLER"}, "caller_id": "bot"}}},
				OutgoingAuth: []AuthPluginConfig{{Type: tc.command, Params: tc.want}},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}
}

func TestCustomAPIRejectsInvalidOptions(t *testing.T) {
	for _, tc := range []struct {
		command string
		flags   []string
		hint    string
	}{
		{"token", nil, "-token"},
		{"token", []string{"-token", "env:UP", "-destination="}, "-destination"},
		{"token", []string{"-token", "env:UP", "-destination", "https://PRIVATE@host/"}, "-destination"},
		{"token", []string{"-token", "env:UP", "-destination", "wss://host:PRIVATE/"}, "-destination"},
		{"token", []string{"-token", "env:UP", "-header", "Sec-WebSocket-Key"}, "reserved"},
		{"token", []string{"-token", "env:UP", "-prefix", "PRIVATE\n"}, "prefix"},
		{"jwt", nil, "-signing-key"},
		{"jwt", []string{"-signing-key", "PRIVATE"}, "-signing-key"},
		{"jwt", []string{"-signing-key", "env:KEY", "-algorithm", "none"}, "algorithm"},
		{"jwt", []string{"-signing-key", "env:KEY", "-ttl", "0s"}, "ttl"},
		{"jwt", []string{"-signing-key", "env:KEY", "-subject", "PRIVATE", "-subject-from-caller"}, "subject"},
		{"jwt", []string{"-signing-key", "env:KEY", "-audience=", "-audience", "primary"}, "audience"},
		{"oauth2", []string{"-token-url", "https://id.example.org/token", "-client-id", "orders", "-client-secret", "env:SECRET", "-resource", "PRIVATE", "-resource", "urn:example:orders"}, "resource"},
		{"oauth2", nil, "token_url"},
		{"oauth2", []string{"-token-url", "http://PRIVATE.test/token"}, "HTTPS"},
		{"oauth2", []string{"-token-url", "https://issuer.test/token", "-client-id", "PRIVATE"}, "client_secret"},
		{"oauth2", []string{"-client-secret", "PRIVATE"}, "-client-secret"},
		{"oauth2", []string{"-refresh-token", "unknown:PRIVATE"}, "-refresh-token"},
		{"oauth2", []string{"-token-url", "https://issuer.test/token", "-refresh-token", "env:T", "-resource", "PRIVATE"}, "absolute URI"},
	} {
		i, err := Get(tc.command)(append([]string{"-destination", "https://api.example.org"}, tc.flags...))
		if err == nil || i.Name != "" || !strings.Contains(err.Error(), tc.hint) || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("expected redacted %s error for %s, got %v", tc.hint, tc.command, err)
		}
	}
}

func TestCallerJWTAndExchange(t *testing.T) {
	caller := []string{"-caller-jwt-key", "file:/keys/public.pem", "-caller-algorithm", "RS256", "-caller-issuer", "https://id.example", "-caller-audience", "proxy"}
	for _, tc := range []struct {
		header []string
		prefix string
	}{
		{nil, ""}, {[]string{"-caller-header", "X-Auth"}, ""}, {[]string{"-caller-header", "X-Auth", "-caller-prefix", "JWT "}, "JWT "},
	} {
		args := append([]string{"-token", "env:UP"}, caller...)
		route, err := Get("slack")(append(args, tc.header...))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"secrets": []string{"file:/keys/public.pem"}, "algorithm": "RS256", "issuer": "https://id.example", "audience": "proxy"}
		if tc.header != nil {
			want["header"] = "X-Auth"
			want["prefix"] = tc.prefix
		}
		if !reflect.DeepEqual(route.IncomingAuth, []AuthPluginConfig{{Type: "jwt", Params: want}}) || route.OutgoingAuth[0].Type != "token" {
			t.Fatal(route)
		}
	}
	args := []string{"-destination", "wss://api.example", "-token-url", "https://id.example/token", "-exchange-caller", "-subject-token-type", "urn:ietf:params:oauth:token-type:jwt", "-audience", "upstream", "-client-id", "proxy", "-client-secret", "env:OAUTH", "-client-auth", "basic"}
	route, err := Get("oauth2")(append(args, caller...))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"token_url": "https://id.example/token", "grant_type": "token_exchange", "subject_token_from_caller": true, "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "client_id": "proxy", "client_auth": "basic", "client_secret": "env:OAUTH", "audience": "upstream"}
	if !reflect.DeepEqual(route.OutgoingAuth, []AuthPluginConfig{{Type: "oauth2", Params: want}}) || ValidateCaller(route) != nil {
		t.Fatal(route)
	}
	if _, err := Get("oauth2")(append(args, "-refresh-token", "env:REFRESH")); err == nil {
		t.Fatal("accepted two grants")
	}
}

func TestValidateCaller(t *testing.T) {
	exchange := AuthPluginConfig{Type: "oauth2", Params: map[string]any{"subject_token_from_caller": true}}
	signer := AuthPluginConfig{Type: "jwt", Params: map[string]any{"subject_from_caller": true}}
	token := AuthPluginConfig{Type: "token", Params: map[string]any{"secrets": []string{"env:CALLER"}}}
	identified := AuthPluginConfig{Type: "token", Params: map[string]any{"secrets": []string{"env:CALLER"}, "caller_id": "bot"}}
	introspect := AuthPluginConfig{Type: "oauth2", Params: map[string]any{"introspection_url": "https://id.example/introspect", "client_id": "reader", "client_secret": "env:KEY"}}
	for _, tc := range []struct {
		in   []AuthPluginConfig
		out  AuthPluginConfig
		hint string
	}{
		{nil, token, ""}, {[]AuthPluginConfig{token}, token, ""}, {nil, signer, "-subject-from-caller"}, {[]AuthPluginConfig{token}, signer, "-caller-id"},
		{[]AuthPluginConfig{identified}, signer, ""}, {nil, exchange, "-exchange-caller"}, {[]AuthPluginConfig{identified}, exchange, "-caller-jwt-key"},
		{[]AuthPluginConfig{introspect}, exchange, ""}, {[]AuthPluginConfig{{Type: "jwt"}}, exchange, "existing jwt"},
		{[]AuthPluginConfig{{Type: "custom-linked-plugin"}}, exchange, ""},
		{[]AuthPluginConfig{{Type: "mtls"}}, token, ""},
		{[]AuthPluginConfig{{Type: "token", Params: map[string]any{"secrets": []string{"env:T"}, "unknown_policy": true}}}, token, "existing token"},
	} {
		err := ValidateCaller(Integration{IncomingAuth: tc.in, OutgoingAuth: []AuthPluginConfig{tc.out}})
		if (err == nil) != (tc.hint == "") || err != nil && !strings.Contains(err.Error(), tc.hint) {
			t.Errorf("%v -> %s: %v, expected %q", tc.in, tc.out.Type, err, tc.hint)
		}
	}
}

func TestWebSocketCallerFlags(t *testing.T) {
	const site = "https://app.example"
	args := []string{"-destination", "wss://upstream.example", "-token", "env:KEY"}
	build := func(flags ...string) (Integration, error) {
		return Get("token")(append(args, flags...))
	}
	for _, bad := range [][]string{
		{"-websocket-cookie", "sid", "-websocket-origin", site},
		{"-caller-token", "env:CALLER", "-websocket-cookie", "sid"},
		{"-caller-token", "env:CALLER", "-websocket-origin", site},
		{"-caller-token", "env:CALLER", "-websocket-cookie", "sid", "-websocket-origin", "*"},
	} {
		if _, err := build(bad...); err == nil {
			t.Fatal("accepted bad flags", bad)
		}
	}
	route, err := build("-caller-token", "env:CALLER", "-websocket-cookie", "sid", "-websocket-origin", site, "-websocket-origin=https://other.example")
	if err != nil {
		t.Fatal(err)
	}
	params := route.IncomingAuth[0].Params
	if params["websocket_cookie"] != "sid" || !reflect.DeepEqual(params["websocket_origins"], []string{site, "https://other.example"}) || ValidateCaller(route) != nil {
		t.Fatal("lost browser settings", params)
	}
	params["header"] = "Cookie"
	if err := ValidateCaller(route); err == nil {
		t.Fatal("accepted conflict with retained caller header")
	}
}

func TestCallerJWTConstraints(t *testing.T) {
	args := []string{"-destination", "https://api.example", "-token-url", "https://id.example/token", "-client-id", "proxy", "-client-secret", "env:SECRET", "-scope", "backend.write", "-exchange-caller", "-caller-jwks-url", "https://id.example/keys", "-caller-issuer", "https://id.example", "-caller-algorithm", "RS256"}
	build := func(extra ...string) (Integration, error) { return Get("oauth2")(append(args, extra...)) }
	route, err := build("-caller-claim", "client_id", "-caller-scope-claim", "scp", "-caller-scope", "api.read api.list", "-caller-scope", "api.write", "-caller-require", "client_id=app", "-caller-require", "tenant=a=b")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"jwks_url": "https://id.example/keys", "issuer": "https://id.example", "algorithm": "RS256", "caller_claim": "client_id",
		"required_claims": map[string]string{"client_id": "app", "tenant": "a=b"},
		"required_scopes": []string{"api.read", "api.list", "api.write"}, "scope_claim": "scp",
	}
	if !reflect.DeepEqual(route.IncomingAuth[0].Params, want) || route.OutgoingAuth[0].Params["scope"] != "backend.write" || ValidateCaller(route) != nil {
		t.Fatal("caller constraints mixed with grant options", route)
	}
	for _, extra := range [][]string{
		{"-caller-require", "PRIVATE"}, {"-caller-require", "client_id="}, {"-caller-require", "=PRIVATE"},
		{"-caller-require", "client_id=PRIVATE", "-caller-require", "client_id=B"},
		{"-caller-require", "tenant=PRIVATE"}, {"-caller-audience", "api", "-caller-claim="},
		{"-caller-audience", "api", "-caller-scope-claim", "scp"}, {"-caller-audience", "api", "-caller-scope", ""},
	} {
		if _, err := build(extra...); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Error("missing or unredacted validation error")
		}
	}
}

func TestIntrospectionCallerFlags(t *testing.T) {
	endpoint := "https://id.example/introspect"
	check := []string{"-caller-introspection-url", endpoint, "-caller-client-id", "checker", "-caller-client-secret", "env:INTROSPECT"}
	route, err := Get("slack")(append(check,
		"-token", "env:SLACK", "-caller-claim", "client_id", "-caller-scope", "chat.post",
		"-caller-audience", "bot", "-caller-require", "tenant=demo", "-caller-client-auth", "body",
		"-caller-header", "X-Client", "-websocket-cookie", "sid", "-websocket-origin", "https://app.example",
	))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"introspection_url": endpoint, "client_id": "checker", "client_secret": "env:INTROSPECT", "client_auth": "body",
		"header": "X-Client", "prefix": "", "audience": "bot", "caller_claim": "client_id", "required_scopes": []string{"chat.post"},
		"required_claims": map[string]string{"tenant": "demo"}, "websocket_cookie": "sid", "websocket_origins": []string{"https://app.example"},
	}
	if !reflect.DeepEqual(route.IncomingAuth, []AuthPluginConfig{{Type: "oauth2", Params: want}}) || ValidateCaller(route) != nil {
		t.Fatalf("bad caller settings: %+v", route.IncomingAuth)
	}
	// Incoming and outgoing options address different providers. Parsing
	// does not resolve the local certificate references.
	route, err = Get("oauth2")([]string{
		"-destination", "wss://api.example", "-token-url", "https://exchange.example/token", "-client-id", "actor", "-client-secret", "env:GRANT", "-scope", "service", "-exchange-caller",
		"-caller-introspection-url", endpoint, "-caller-client-id", "rs", "-caller-tls-ca", "file:/provider.pem", "-caller-tls-key", "env:KEY", "-caller-tls-cert", "env:CERT",
		"-caller-scope", "caller", "-caller-issuer", "identity", "-caller-header", "X-API", "-caller-prefix", "Bearer ",
	})
	if err != nil || ValidateCaller(route) != nil {
		t.Fatal(err)
	}
	in, out := route.IncomingAuth[0].Params, route.OutgoingAuth[0].Params
	want = map[string]any{
		"introspection_url": endpoint, "client_id": "rs", "tls_ca": "file:/provider.pem", "tls_key": "env:KEY", "tls_cert": "env:CERT",
		"issuer": "identity", "required_scopes": []string{"caller"}, "header": "X-API", "prefix": "Bearer ",
	}
	if !reflect.DeepEqual(in, want) || out["client_id"] != "actor" || out["client_secret"] != "env:GRANT" || out["scope"] != "service" || out["tls_cert"] != nil || out["subject_token_from_caller"] != true {
		t.Fatal("mixed caller and grant settings")
	}
	for _, args := range [][]string{
		{"-caller-introspection-url", endpoint},
		{"-caller-client-id", "rs"},
		{"-caller-jwt-key", "env:PUB", "-caller-algorithm", "RS256", "-caller-tls-ca", "env:CA"},
		{"-caller-jwks-url", "https://id.example/keys", "-caller-algorithm", "RS256", "-caller-client-secret", "env:SECRET"},
		{"-caller-token", "env:T", "-caller-client-secret", "env:C"},
		{"-caller-introspection-url", endpoint, "-caller-algorithm", "RS256"},
		{"-caller-introspection-url", endpoint, "-caller-client-id", "checker", "-caller-client-secret", "PRIVATE"},
		{"-caller-introspection-url", endpoint, "-caller-client-id", "checker", "-caller-tls-cert", "env:C"},
		{"-caller-introspection-url", "http://PRIVATE.example", "-caller-client-id", "checker", "-caller-client-secret", "env:S"},
		{"-caller-introspection-url", endpoint, "-caller-jwks-url", "https://id.example/keys"},
		{"-caller-introspection-url", endpoint, "-signing-secret", "env:HOOK"},
	} {
		if got, err := Get("slack")(append(args, "-token", "env:UP")); err == nil || got.Name != "" || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("missing or unredacted caller error", err)
		}
	}
}

func TestPresetHelp(t *testing.T) {
	for _, hook := range []bool{false, true} {
		f := newPresetFlags("reports")
		f.apiToken()
		f.Bool("exchange-caller", false, "delegate a token")
		if hook {
			f.webhook("signing-secret")
		}
		var buf bytes.Buffer
		f.SetOutput(&buf)
		if err := f.parse([]string{"-name", "PRIVATE", "-caller-client-secret", "env:PRIVATE", "-help"}); err != flag.ErrHelp {
			t.Fatal(err)
		}
		help := buf.String()
		if strings.Contains(help, "PRIVATE") || strings.Contains(help, "optional, choose one") == hook {
			t.Fatal("incorrect defaults or disclosed input")
		}
		for _, section := range []string{"Route", "Upstream authentication", "Caller authentication", "Introspection client", "Provider TLS (JWKS or introspection)", "JWT and introspection checks", "Browser WebSockets"} {
			if !strings.Contains(help, "\n"+section) {
				t.Errorf("missing help section %s", section)
			}
		}
		f.VisitAll(func(opt *flag.Flag) {
			if strings.Count(help, "\n  -"+opt.Name+" ") != 1 {
				t.Errorf("missing or duplicated flag %s", opt.Name)
			}
		})
	}
}

func TestCredentialFlags(t *testing.T) {
	for _, tc := range []struct {
		command, key string
		extra        []string
	}{
		{"token", "-token", []string{"-destination", "wss://service.example"}},
		{"jwt", "-signing-key", []string{"-destination", "https://service.example", "-algorithm", "RS256"}},
		{"openai", "-token", nil},
		{"twilio", "-token", nil},
		{"linear", "-api-key", nil},
		{"slack", "-token", nil},
		{"datadog", "-api-key", []string{"-app-key", "env:C", "-app-key", "env:D"}},
	} {
		t.Run(tc.command, func(t *testing.T) {
			args := []string{tc.key, "env:A", "-caller-token", "env:IN", "-credential-selection", "sticky_header", tc.key, "env:B"}
			route, err := Get(tc.command)(append(args, tc.extra...))
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateCaller(route); err != nil {
				t.Fatal(err)
			}
			if route.CredentialSelection != "sticky_header" || !reflect.DeepEqual(route.OutgoingAuth[0].Params["secrets"], []string{"env:A", "env:B"}) {
				t.Fatal("credential order or mode changed")
			}
			if tc.command == "datadog" && !reflect.DeepEqual(route.OutgoingAuth[1].Params["secrets"], []string{"env:C", "env:D"}) {
				t.Fatal("paired credential list lost")
			}
		})
	}
	for _, tc := range []struct {
		command, match string
		args           []string
	}{
		{"openai", "-token", []string{"-token", "PRIVATE", "-token", "env:OK"}},
		{"openai", "-token", []string{"-token", "env:OK", "-token", "PRIVATE"}},
		{"openai", "-credential-selection", []string{"-token", "env:A", "-credential-selection", "PRIVATE"}},
		{"openai", "-credential-selection", []string{"-token", "env:A", "-credential-selection="}},
		{"openai", "caller ID", []string{"-token", "env:A", "-token", "env:B", "-credential-selection", "sticky", "-caller-token", "env:IN"}},
		{"openai", "caller header", []string{"-token", "env:A", "-token", "env:B", "-credential-selection", "sticky_header", "-caller-token", "env:IN", "-caller-header", "x-at-affinity"}},
		{"datadog", "equal lengths", []string{"-api-key", "env:A", "-api-key", "env:B", "-app-key", "env:C", "-app-key", "env:D", "-app-key", "env:E", "-credential-selection", "round_robin"}},
	} {
		route, err := Get(tc.command)(tc.args)
		if err == nil {
			err = ValidateCaller(route)
		}
		if err == nil || !strings.Contains(err.Error(), tc.match) || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("expected redacted %s error, got %v", tc.match, err)
		}
	}
	invalid := Integration{CredentialSelection: "round_robin", OutgoingAuth: []AuthPluginConfig{{Type: "passthrough"}, {Type: "token", Params: map[string]any{"secrets": "wrong"}}}}
	if err := ValidateCaller(invalid); err == nil || !strings.Contains(err.Error(), "outgoing token") {
		t.Fatal("expected invalid upstream settings")
	}
}
