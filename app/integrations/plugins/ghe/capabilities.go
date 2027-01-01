package ghe

import integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"

func init() {
	integrationplugins.RegisterCapability("ghe", "comment", integrationplugins.GitHubIssueCapability("POST", "/*/comments"))
	integrationplugins.RegisterCapability("ghe", "create_issue", integrationplugins.GitHubIssueCapability("POST", ""))
	integrationplugins.RegisterCapability("ghe", "update_issue", integrationplugins.GitHubIssueCapability("PATCH", "/*"))
}
