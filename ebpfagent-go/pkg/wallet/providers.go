package wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

type provider string

const (
	chatAPI      provider = "chat"
	responsesAPI provider = "responses"
	messagesAPI  provider = "messages"
)

type functionDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
	Strict      *bool           `json:"strict,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string  `json:"name"`
		Arguments *string `json:"arguments"`
	} `json:"function"`
}

type message struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content,omitempty"`
	ToolCalls  []toolCall      `json:"tool_calls,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
}

type streamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type chatRequest struct {
	Model         string         `json:"model"`
	Messages      []message      `json:"messages"`
	Stream        bool           `json:"stream,omitempty"`
	MaxTokens     *int64         `json:"max_tokens,omitempty"`
	MaxComplete   *int64         `json:"max_completion_tokens,omitempty"`
	StreamOptions *streamOptions `json:"stream_options,omitempty"`
	Tools         []struct {
		Type     string             `json:"type"`
		Function functionDefinition `json:"function"`
	} `json:"tools,omitempty"`
	ToolChoice  string   `json:"tool_choice,omitempty"`
	Parallel    *bool    `json:"parallel_tool_calls,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
}

type responsesBase struct {
	Model        string          `json:"model"`
	Input        json.RawMessage `json:"input"`
	Instructions string          `json:"instructions,omitempty"`
	MaxOutput    *int64          `json:"max_output_tokens,omitempty"`
	Stream       bool            `json:"stream,omitempty"`
	Store        *bool           `json:"store,omitempty"`
	ToolChoice   string          `json:"tool_choice,omitempty"`
	Parallel     *bool           `json:"parallel_tool_calls,omitempty"`
	Temperature  *float64        `json:"temperature,omitempty"`
}

type responseFunction struct {
	Type string `json:"type"`
	functionDefinition
}

type responsesRequest struct {
	responsesBase
	Tools []responseFunction `json:"tools,omitempty"`
}

type claudeRequest struct {
	Thinking *struct {
		Type string `json:"type"`
	} `json:"thinking,omitempty"`
	Model     string          `json:"model"`
	MaxTokens *int64          `json:"max_tokens"`
	Stream    bool            `json:"stream,omitempty"`
	System    json.RawMessage `json:"system,omitempty"`
	Messages  []message       `json:"messages"`
	Tools     []struct {
		Type        string          `json:"type,omitempty"`
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		InputSchema json.RawMessage `json:"input_schema"`
	} `json:"tools,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
}

type preparedRequest struct {
	steps          []toolStep
	restricted     bool
	responsesInput json.RawMessage
	model          string
	stream         bool
	output         int64
	body           []byte
	price          Price
}

func (p provider) prepare(reader io.Reader, prices map[string]Price) (preparedRequest, string) {
	return p.prepareProfile(reader, prices, false)
}

func (p provider) prepareProfile(reader io.Reader, prices map[string]Price, codex bool) (preparedRequest, string) {
	var req any
	var model string
	var stream bool
	var output **int64
	var input json.RawMessage
	switch p {
	case chatAPI:
		r := &chatRequest{}
		if !decodeRequest(reader, r) || !validChatMessages(r.Messages) || !toolChoice(r.ToolChoice) {
			return preparedRequest{}, "unsupported_chat_request"
		}
		for _, tool := range r.Tools {
			if tool.Type != "function" || !validFunction(tool.Function) {
				return preparedRequest{}, "unsupported_tool"
			}
		}
		if r.MaxTokens != nil && r.MaxComplete != nil || !r.Stream && r.StreamOptions != nil {
			return preparedRequest{}, "invalid_request_limits"
		}
		output = &r.MaxComplete
		if r.MaxTokens != nil {
			output = &r.MaxTokens
		}
		if r.Stream {
			r.StreamOptions = &streamOptions{IncludeUsage: true}
		}
		req, model, stream = r, r.Model, r.Stream
	case responsesAPI:
		if codex {
			r := &codexRequest{}
			if !decodeRequest(reader, r) || !r.valid() {
				return preparedRequest{}, "unsupported_codex_request"
			}
			req, model, stream, output = r, r.Model, r.Stream, &r.MaxOutput
			input = r.Input
			break
		}
		r := &responsesRequest{}
		if !decodeRequest(reader, r) || !validResponsesInput(r.Input) || !toolChoice(r.ToolChoice) {
			return preparedRequest{}, "unsupported_responses_request"
		}
		for _, tool := range r.Tools {
			if tool.Type != "function" || !validFunction(tool.functionDefinition) {
				return preparedRequest{}, "unsupported_tool"
			}
		}
		req, model, stream, output = r, r.Model, r.Stream, &r.MaxOutput
		input = r.Input
	case messagesAPI:
		r := &claudeRequest{}
		if !decodeRequest(reader, r) || !validClaudeMessages(r.Messages) ||
			(len(r.System) != 0 && !validText(r.System, "text")) {
			return preparedRequest{}, "unsupported_messages_request"
		}
		if r.Thinking != nil && r.Thinking.Type != "disabled" {
			return preparedRequest{}, "unsupported_thinking_mode"
		}
		for _, tool := range r.Tools {
			if (tool.Type != "" && tool.Type != "custom") || !validID(tool.Name) || !object(tool.InputSchema) {
				return preparedRequest{}, "unsupported_tool"
			}
		}
		req, model, stream, output = r, r.Model, r.Stream, &r.MaxTokens
	default:
		return preparedRequest{}, "unsupported_protocol"
	}
	price, ok := prices[model]
	if !ok {
		return preparedRequest{}, "unpriced_model"
	}
	if *output == nil {
		*output = &price.OutputBound
	}
	if **output < 1 || **output > price.OutputBound {
		return preparedRequest{}, "invalid_request_limits"
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return preparedRequest{}, "invalid_request"
	}
	return preparedRequest{model: model, stream: stream, output: **output, price: price, body: raw, responsesInput: input}, ""
}

func decodeRequest(reader io.Reader, dst any) bool {
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(json.RawMessage)) == io.EOF
}

func toolChoice(s string) bool { return s == "" || s == "auto" || s == "none" || s == "required" }

func object(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '{'
}

func validFunction(f functionDefinition) bool {
	return validID(f.Name) && (len(f.Parameters) == 0 || object(f.Parameters))
}

func validChatMessages(messages []message) bool {
	if len(messages) == 0 {
		return false
	}
	for _, m := range messages {
		if m.Role == "tool" {
			if len(m.ToolCalls) > 0 || !validID(m.ToolCallID) || !validText(m.Content, "text") {
				return false
			}
			continue
		}
		if m.ToolCallID != "" {
			return false
		}
		switch m.Role {
		case "assistant":
			for _, call := range m.ToolCalls {
				if call.Type != "function" || !validID(call.ID) || !validID(call.Function.Name) || call.Function.Arguments == nil {
					return false
				}
			}
			if len(m.ToolCalls) > 0 && (len(m.Content) == 0 || bytes.Equal(m.Content, []byte("null"))) {
				continue
			}
		case "user", "system", "developer":
			if len(m.ToolCalls) > 0 {
				return false
			}
		default:
			return false
		}
		if !validText(m.Content, "text") {
			return false
		}
	}
	return true
}

func validText(raw json.RawMessage, types ...string) bool {
	if isString(raw) {
		return true
	}
	var blocks []struct {
		Type string  `json:"type"`
		Text *string `json:"text"`
	}
	if !decodeRequest(bytes.NewReader(raw), &blocks) || len(blocks) == 0 {
		return false
	}
	for _, b := range blocks {
		valid := false
		for _, t := range types {
			valid = valid || t == b.Type
		}
		if !valid || b.Text == nil {
			return false
		}
	}
	return true
}

func isString(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '"' }

type responseItem struct {
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	CallID    string          `json:"call_id"`
	Name      string          `json:"name"`
	Arguments *string         `json:"arguments"`
	Output    json.RawMessage `json:"output"`
}

func validResponsesInput(raw json.RawMessage) bool {
	if isString(raw) {
		return true
	}
	var items []responseItem
	if !decodeRequest(bytes.NewReader(raw), &items) || len(items) == 0 {
		return false
	}
	for _, i := range items {
		if !i.valid() {
			return false
		}
	}
	return true
}

func (i responseItem) valid() bool {
	switch i.Type {
	case "", "message":
		if i.Role != "user" && i.Role != "assistant" && i.Role != "developer" && i.Role != "system" ||
			!validText(i.Content, "input_text", "output_text") || i.CallID != "" || i.Name != "" || i.Arguments != nil || len(i.Output) != 0 {
			return false
		}
	case "function_call":
		if !validID(i.CallID) || !validID(i.Name) || i.Arguments == nil || i.Role != "" || len(i.Content) != 0 || len(i.Output) != 0 {
			return false
		}
	case "function_call_output":
		if !validID(i.CallID) || !validText(i.Output, "input_text") || i.Role != "" || len(i.Content) != 0 || i.Name != "" || i.Arguments != nil {
			return false
		}
	default:
		return false
	}
	return true
}

func validClaudeMessages(messages []message) bool {
	if len(messages) == 0 {
		return false
	}
	for _, m := range messages {
		if (m.Role != "user" && m.Role != "assistant") || len(m.ToolCalls) != 0 || m.ToolCallID != "" {
			return false
		}
		if isString(m.Content) {
			continue
		}
		var blocks []struct {
			Type      string          `json:"type"`
			Text      *string         `json:"text"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			ToolUseID string          `json:"tool_use_id"`
			Content   json.RawMessage `json:"content"`
			IsError   *bool           `json:"is_error"`
		}
		if !decodeRequest(bytes.NewReader(m.Content), &blocks) || len(blocks) == 0 {
			return false
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				if b.Text == nil {
					return false
				}
			case "tool_use":
				if m.Role != "assistant" || !validID(b.ID) || !validID(b.Name) || !object(b.Input) {
					return false
				}
			case "tool_result":
				if m.Role != "user" || !validID(b.ToolUseID) || len(b.Content) != 0 && !validText(b.Content, "text") {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

func (p provider) copyAuth(in, out http.Header) error {
	if p == messagesAPI {
		version := in.Get("Anthropic-Version")
		key := in.Get("X-Api-Key")
		if key == "" {
			key, _ = cutBearer(in.Get("Authorization"))
		}
		if version != "2023-06-01" || key == "" || in.Get("Anthropic-Beta") != "" {
			return errors.New("supported Anthropic version and API key required")
		}
		if out != nil {
			out.Set("Anthropic-Version", version)
			out.Set("X-Api-Key", key)
		}
		return nil
	}
	auth := in.Get("Authorization")
	token, ok := cutBearer(auth)
	if !ok || token == "" {
		return errors.New("bearer required")
	}
	if out != nil {
		out.Set("Authorization", auth)
	}
	return nil
}
