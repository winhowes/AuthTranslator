package openai

import (
	"errors"
	"net/http"
	"strings"

	integrationplugins "github.com/winhowes/AuthTranslator/app/integrations"
)

func init() {
	integrationplugins.RegisterCapability("openai", "chat_completion", modelRequest("/v1/chat/completions"))
	integrationplugins.RegisterCapability("openai", "create_embedding", modelRequest("/v1/embeddings"))
	integrationplugins.RegisterCapability("openai", "create_response", modelRequest("/v1/responses"))
	integrationplugins.RegisterCapability("openai", "list_models", get("/v1/models", integrationplugins.ProtocolHTTP))
	integrationplugins.RegisterCapability("openai", "responses_websocket", get("/v1/responses", integrationplugins.ProtocolWebSocket))
}

func get(path string, protocol integrationplugins.RequestProtocol) integrationplugins.CapabilitySpec {
	return integrationplugins.CapabilitySpec{
		Generate: func(map[string]any) ([]integrationplugins.CallRule, error) {
			return []integrationplugins.CallRule{{
				Path: path, Methods: map[string]integrationplugins.RequestConstraint{
					http.MethodGet: {Protocol: protocol},
				},
			}}, nil
		},
	}
}

// An unrestricted grant streams without buffering the input. With a model
// restriction, emit one alternative per exact ID. WebSocket frames are
// opaque to the proxy, so only HTTP operations expose this option.
func modelRequest(path string) integrationplugins.CapabilitySpec {
	return integrationplugins.CapabilitySpec{
		Params: []string{"model"},
		Generate: func(params map[string]any) ([]integrationplugins.CallRule, error) {
			post := func(body map[string]any) integrationplugins.CallRule {
				return integrationplugins.CallRule{Path: path, Methods: map[string]integrationplugins.RequestConstraint{
					http.MethodPost: {Body: body},
				}}
			}
			raw, scoped := params["model"]
			if !scoped {
				return []integrationplugins.CallRule{post(nil)}, nil
			}
			models, err := modelIDs(raw)
			if err != nil {
				return nil, err
			}
			rules := make([]integrationplugins.CallRule, len(models))
			for i, id := range models {
				rules[i] = post(map[string]any{"model": id})
			}
			return rules, nil
		},
	}
}

func modelIDs(raw any) ([]string, error) {
	var models []string
	switch values := raw.(type) {
	case string:
		models = []string{values}
	case []string:
		models = values
	case []any:
		models = make([]string, len(values))
		for i, value := range values {
			models[i], _ = value.(string)
		}
	}
	if len(models) == 0 {
		return nil, errors.New("model must be an ID or a nonempty list of IDs")
	}
	seen := make(map[string]bool, len(models))
	for _, model := range models {
		if strings.TrimSpace(model) == "" || seen[model] {
			return nil, errors.New("model IDs must be distinct nonempty strings")
		}
		seen[model] = true
	}
	return models, nil
}
