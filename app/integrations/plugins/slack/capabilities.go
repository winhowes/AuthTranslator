package slack

import (
	"fmt"
	"strings"
	"unicode"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

func init() {
	integrationplugins.RegisterCapability("slack", "post_as", integrationplugins.CapabilitySpec{
		Params: []string{"username"},
		Generate: func(p map[string]interface{}) ([]integrationplugins.CallRule, error) {
			user, _ := p["username"].(string)
			if strings.TrimSpace(user) == "" {
				return nil, fmt.Errorf("username required")
			}
			rule := integrationplugins.CallRule{Path: "/api/chat.postMessage", Methods: map[string]integrationplugins.RequestConstraint{"POST": {Body: map[string]interface{}{"username": user}}}}
			return []integrationplugins.CallRule{rule}, nil
		},
	})

	integrationplugins.RegisterCapability("slack", "post_channels_as", integrationplugins.CapabilitySpec{
		Params: []string{"username", "channels"},
		Generate: func(p map[string]interface{}) ([]integrationplugins.CallRule, error) {
			user, _ := p["username"].(string)
			ch, _ := p["channels"].([]interface{})
			if strings.TrimSpace(user) == "" || len(ch) == 0 {
				return nil, fmt.Errorf("username and channels required")
			}
			return channelRules(map[string]interface{}{"username": user}, ch)
		},
	})

	integrationplugins.RegisterCapability("slack", "post_channels", integrationplugins.CapabilitySpec{
		Params: []string{"channels"},
		Generate: func(p map[string]interface{}) ([]integrationplugins.CallRule, error) {
			ch, _ := p["channels"].([]interface{})
			if len(ch) == 0 {
				return nil, fmt.Errorf("channels required")
			}
			return channelRules(nil, ch)
		},
	})
}

func channelRules(base map[string]interface{}, channels []interface{}) ([]integrationplugins.CallRule, error) {
	rules := make([]integrationplugins.CallRule, 0, len(channels))
	seen := make(map[string]bool, len(channels))
	for _, value := range channels {
		channel, _ := value.(string)
		if channel == "" || strings.Contains(channel, "*") || strings.IndexFunc(channel, unicode.IsSpace) >= 0 || strings.IndexFunc(channel, unicode.IsControl) >= 0 || seen[channel] {
			return nil, fmt.Errorf("channels must contain distinct, nonempty channel names or IDs")
		}
		seen[channel] = true
		body := make(map[string]interface{}, len(base)+1)
		for k, v := range base {
			body[k] = v
		}
		body["channel"] = channel
		rules = append(rules, integrationplugins.CallRule{
			Path: "/api/chat.postMessage",
			Methods: map[string]integrationplugins.RequestConstraint{
				"POST": {Body: body},
			},
		})
	}
	return rules, nil
}
