package monday

import integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"

func init() {
	for _, name := range []string{"create_item", "update_status", "add_comment"} {
		integrationplugins.RegisterCapability("monday", name, integrationplugins.GraphQLCapability("/v2", name))
	}
}
