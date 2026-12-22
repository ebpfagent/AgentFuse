package wallet

import (
	"bytes"
	"encoding/json"
	"errors"
)

// normalizeClaudeCodeText is an explicit compatibility mode, not a transparent
// general Anthropic adapter. It strips only known non-semantic CLI metadata and
// enforces disabled thinking; all other fields go through the strict validator.
func normalizeClaudeCodeText(raw []byte) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	if body == nil {
		return nil, errors.New("request must be an object")
	}
	if value, ok := body["metadata"]; ok {
		var metadata struct {
			UserID string `json:"user_id"`
		}
		if !decodeRequest(bytes.NewReader(value), &metadata) {
			return nil, errors.New("unsupported metadata")
		}
		delete(body, "metadata")
	}
	if value, ok := body["output_config"]; ok {
		var output struct {
			Effort string `json:"effort"`
		}
		if !decodeRequest(bytes.NewReader(value), &output) {
			return nil, errors.New("unsupported output config")
		}
		delete(body, "output_config")
	}
	if value, ok := body["thinking"]; ok {
		var thinking struct {
			Type string `json:"type"`
		}
		if !decodeRequest(bytes.NewReader(value), &thinking) || thinking.Type != "disabled" {
			return nil, errors.New("text profile requires disabled thinking")
		}
	}
	body["thinking"] = json.RawMessage(`{"type":"disabled"}`)
	return json.Marshal(body)
}
