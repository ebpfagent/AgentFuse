package wallet

import (
	"encoding/json"
	"math"
)

type tokenUsage struct {
	Input  int64
	Output int64
	Read   int64
	Write  int64
}

func (u tokenUsage) totalInput() int64 { return u.Input + u.Read + u.Write }

func (u tokenUsage) amount(p Price, kind provider) (int64, bool) {
	if u.Input < 0 || u.Read < 0 || u.Write < 0 || u.Output < 0 ||
		u.Input > maxTokens || u.Read > maxTokens || u.Write > maxTokens || u.Output > maxTokens ||
		u.totalInput() <= 0 || u.totalInput() > maxTokens {
		return 0, false
	}
	read, write := p.InputRate, p.InputRate
	if p.CachedRead != nil {
		read = *p.CachedRead
	} else if kind == messagesAPI && u.Read > 0 {
		return 0, false
	}
	if p.CacheWrite != nil {
		write = *p.CacheWrite
	} else if u.Write > 0 {
		return 0, false
	}
	return rounded(u.Input*p.InputRate+u.Read*read+u.Write*write) + rounded(u.Output*p.OutputRate), true
}

type providerUsage struct {
	Prompt        *int64 `json:"prompt_tokens"`
	Completion    *int64 `json:"completion_tokens"`
	Input         *int64 `json:"input_tokens"`
	Output        *int64 `json:"output_tokens"`
	CacheRead     *int64 `json:"cache_read_input_tokens"`
	CacheWrite    *int64 `json:"cache_creation_input_tokens"`
	PromptDetails struct {
		Cached int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputDetails struct {
		Cached int64 `json:"cached_tokens"`
		Write  int64 `json:"cache_write_tokens"`
	} `json:"input_tokens_details"`
}

type providerReply struct {
	Model  string         `json:"model"`
	Status string         `json:"status"`
	Usage  *providerUsage `json:"usage"`
}

func (r providerReply) usage(kind provider, model string) (tokenUsage, bool) {
	if r.Usage == nil || r.Model != model {
		return tokenUsage{}, false
	}
	u := r.Usage
	switch kind {
	case chatAPI:
		return splitUsage(u.Prompt, u.Completion, u.PromptDetails.Cached, 0)
	case responsesAPI:
		return splitUsage(u.Input, u.Output, u.InputDetails.Cached, u.InputDetails.Write)
	case messagesAPI:
		if u.Input == nil || u.Output == nil {
			return tokenUsage{}, false
		}
		return tokenUsage{Input: *u.Input, Output: *u.Output, Read: value(u.CacheRead), Write: value(u.CacheWrite)}, true
	}
	return tokenUsage{}, false
}

func splitUsage(input, output *int64, read, write int64) (tokenUsage, bool) {
	if input == nil || output == nil || read < 0 || write < 0 || read > math.MaxInt64-write || *input < read+write {
		return tokenUsage{}, false
	}
	return tokenUsage{Input: *input - read - write, Output: *output, Read: read, Write: write}, true
}

func value(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

type streamUsage struct {
	protocol                provider
	model                   string
	usage                   tokenUsage
	reported, invalid, done bool
	updated                 bool
	claudeDelta             bool
	claude                  providerReply
}

func (s *streamUsage) step(raw []byte) {
	s.updated = false
	if len(raw) == 0 {
		return
	}
	if s.protocol == chatAPI {
		if string(raw) == "[DONE]" {
			s.done = true
			return
		}
		var reply providerReply
		if json.Unmarshal(raw, &reply) != nil {
			s.invalid = true
			return
		}
		if reply.Usage != nil {
			s.accept(reply)
		}
		return
	}
	var envelope struct {
		Type     string         `json:"type"`
		Response providerReply  `json:"response"`
		Message  providerReply  `json:"message"`
		Usage    *providerUsage `json:"usage"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		s.invalid = true
		return
	}
	switch s.protocol {
	case responsesAPI:
		switch envelope.Type {
		case "response.completed", "response.incomplete", "response.failed":
			s.done = true
			s.accept(envelope.Response)
		case "error":
			s.invalid, s.done = true, true
		}
	case messagesAPI:
		switch envelope.Type {
		case "message_start":
			if s.claude.Usage != nil {
				s.invalid = true
			}
			s.claude = envelope.Message
			s.accept(s.claude)
		case "message_delta":
			if s.claude.Usage == nil || envelope.Usage == nil {
				s.invalid = true
				return
			}
			mergeUsage(s.claude.Usage, envelope.Usage)
			s.claudeDelta = s.claudeDelta || envelope.Usage.Output != nil
			s.accept(s.claude)
		case "message_stop":
			s.done = true
			if !s.claudeDelta {
				s.invalid = true
				return
			}
			s.accept(s.claude)
		case "error":
			s.invalid, s.done = true, true
		}
	}
}

func mergeUsage(base, newer *providerUsage) {
	if newer.Input != nil {
		base.Input = newer.Input
	}
	if newer.Output != nil {
		base.Output = newer.Output
	}
	if newer.CacheRead != nil {
		base.CacheRead = newer.CacheRead
	}
	if newer.CacheWrite != nil {
		base.CacheWrite = newer.CacheWrite
	}
}

func (s *streamUsage) accept(reply providerReply) {
	u, ok := reply.usage(s.protocol, s.model)
	if !ok || s.reported && (u.Output < s.usage.Output || u.totalInput() < s.usage.totalInput()) {
		s.invalid = true
		return
	}
	s.updated = !s.reported || u != s.usage
	s.usage, s.reported = u, true
}
