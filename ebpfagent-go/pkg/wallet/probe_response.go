package wallet

import "encoding/json"

// Don't forward tool calls during restricted recovery even when the provider
// ignores tool_choice. Only accept the supported text and reasoning events.
func validProbeResponse(raw []byte, stream bool) bool {
	type item struct {
		Type string `json:"type"`
	}
	type reply struct {
		Status string `json:"status"`
		Output []item `json:"output"`
	}
	var r reply
	if stream {
		var e struct {
			Type     string `json:"type"`
			Item     item   `json:"item"`
			Response reply  `json:"response"`
		}
		if json.Unmarshal(raw, &e) != nil {
			return false
		}
		switch e.Type {
		case "response.output_item.added", "response.output_item.done":
			return e.Item.Type == "message" || e.Item.Type == "reasoning"
		case "response.created", "response.in_progress":
			return len(e.Response.Output) == 0
		case "response.content_part.added", "response.content_part.done", "response.output_text.delta", "response.output_text.done", "response.reasoning_summary_part.added", "response.reasoning_summary_part.done", "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done":
			return true
		case "response.completed":
			r = e.Response
		default:
			return false
		}
	} else if json.Unmarshal(raw, &r) != nil {
		return false
	}
	if r.Status != "completed" {
		return false
	}
	for _, o := range r.Output {
		if o.Type != "message" && o.Type != "reasoning" {
			return false
		}
	}
	return true
}
