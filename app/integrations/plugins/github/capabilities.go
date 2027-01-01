package github

import integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"

func init() {
	integrationplugins.RegisterCapability("github", "comment", integrationplugins.GitHubIssueCapability("POST", "/*/comments"))
	integrationplugins.RegisterCapability("github", "create_issue", integrationplugins.GitHubIssueCapability("POST", ""))
	integrationplugins.RegisterCapability("github", "update_issue", integrationplugins.GitHubIssueCapability("PATCH", "/*"))
}
