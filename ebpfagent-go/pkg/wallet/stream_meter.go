package wallet

import (
	"encoding/json"
	"errors"
)

// Only delta fields count as new output. Final text snapshots, signatures and
// protocol metadata are excluded. No prompt or completion text is retained.
func deltaParts(kind provider, raw []byte) ([]string, error) {
	if string(raw) == "[DONE]" {
		return nil, nil
	}
	var event struct {
		Type    string          `json:"type"`
		Delta   json.RawMessage `json:"delta"`
		Choices []struct {
			Delta struct {
				Content   string `json:"content"`
				Refusal   string `json:"refusal"`
				ToolCalls []struct {
					Function struct {
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, err
	}
	switch kind {
	case chatAPI:
		var parts []string
		for _, c := range event.Choices {
			parts = append(parts, c.Delta.Content, c.Delta.Refusal)
			for _, t := range c.Delta.ToolCalls {
				parts = append(parts, t.Function.Arguments)
			}
		}
		return parts, nil
	case responsesAPI:
		switch event.Type {
		case "response.output_text.delta", "response.function_call_arguments.delta", "response.reasoning_text.delta",
			"response.reasoning_summary_text.delta", "response.refusal.delta":
			var text string
			if err := json.Unmarshal(event.Delta, &text); err != nil {
				return nil, err
			}
			return []string{text}, nil
		}
	case messagesAPI:
		if event.Type == "content_block_delta" {
			var d struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Partial  string `json:"partial_json"`
				Thinking string `json:"thinking"`
			}
			if err := json.Unmarshal(event.Delta, &d); err != nil {
				return nil, err
			}
			switch d.Type {
			case "text_delta":
				return []string{d.Text}, nil
			case "input_json_delta":
				return []string{d.Partial}, nil
			case "thinking_delta":
				return []string{d.Thinking}, nil
			}
		}
	default:
		return nil, errors.New("unsupported stream protocol")
	}
	return nil, nil
}

type streamMeter struct {
	repeat         repeatMeter
	usage          streamUsage
	price          Price
	limits         RuntimeLimits
	requestOutput  int64
	textBytes      int64
	lastUsageBytes int64
	report         RuntimeReport
}

func (m *streamMeter) observe(raw []byte) (string, error) {
	m.usage.step(raw)
	if m.usage.invalid {
		return "malformed_stream", errors.New("invalid stream usage or event")
	}
	parts, err := deltaParts(m.usage.protocol, raw)
	if err != nil {
		return "malformed_stream", err
	}
	for _, part := range parts {
		m.textBytes += int64(len(part))
	}
	if m.usage.updated {
		m.lastUsageBytes = m.textBytes
	}
	estimated := max(m.report.EstimatedTokens, m.limits.estimate(m.textBytes))
	cost := m.price.reserveCost(min(estimated, maxTokens))
	if m.usage.reported {
		if _, ok := m.usage.usage.amount(m.price, m.usage.protocol); !ok {
			return "unpriceable_usage", errors.New("invalid or unpriced usage")
		}
		// Unknown coverage uses the larger of text-only estimation and usage
		// plus text arriving afterwards; overlapping observations are not added.
		estimated = max(estimated, m.usage.usage.Output+m.limits.estimate(m.textBytes-m.lastUsageBytes))
		u := m.usage.usage
		m.report.ReportedOutput, m.report.ReportedInput = u.Output, u.totalInput()
		m.report.CachedInput = u.Read
		u.Output = min(estimated, maxTokens)
		cost, _ = u.amount(m.price, m.usage.protocol)
	}
	m.report.TextBytes = m.textBytes
	m.report.EstimatedTokens = estimated
	m.report.EstimatedCost = cost
	if !m.limits.Enabled {
		return "", nil
	}
	m.report.RepeatCount = max(m.report.RepeatCount, m.repeat.feed(parts, m.limits))
	if m.limits.RepeatThreshold > 0 && m.report.RepeatCount >= m.limits.RepeatThreshold {
		return "repeated_output", nil
	}
	if m.usage.reported && (m.usage.usage.totalInput() > m.price.InputBound || m.usage.usage.Output > m.requestOutput) {
		return "provider_usage_bound_violated", nil
	}
	if estimated > min(m.limits.OutputTokens, m.requestOutput) {
		return "runtime_output_limit", nil
	}
	if cost >= m.limits.Cost {
		return "runtime_cost_limit", nil
	}
	return "", nil
}
