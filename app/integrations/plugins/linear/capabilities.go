package linear

import integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"

func init() {
	for _, name := range []string{"create_task", "update_status", "add_comment"} {
		integrationplugins.RegisterCapability("linear", name, integrationplugins.GraphQLCapability("/graphql", name))
	}
}
