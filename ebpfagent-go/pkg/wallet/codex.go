package wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// CodexConfig emits only variable names. Never read credentials or modify the
// user's Codex home. The caller supplies a gateway configuration.
func (c Config) CodexConfig(model, session string) (string, error) {
	if err := c.validate("gateway"); err != nil {
		return "", err
	}
	if !c.CodexResponses || c.endpoint("responses") == "" {
		return "", errors.New("enable codex_responses with a responses upstream")
	}
	if _, ok := c.Models[model]; !ok {
		return "", errors.New("select a priced model with -model")
	}
	_, port, _ := net.SplitHostPort(c.Listen)
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", errors.New("Codex needs a fixed numeric wallet port")
	}
	var headers string
	if len(c.Sessions) > 0 || session != "" {
		s, ok := c.Sessions[session]
		if !ok {
			return "", errors.New("select a configured session with -session")
		}
		if !validSegment(s.TokenEnv) || strings.EqualFold(s.TokenEnv, "WALLET_PROVIDER_KEY") {
			return "", errors.New("use a distinct session token environment name")
		}
		headers = fmt.Sprintf("http_headers = { \"X-Wallet-Session\" = %q }\nenv_http_headers = { \"X-Wallet-Token\" = %q }\n", session, s.TokenEnv)
	}
	return fmt.Sprintf(`model = %q
model_provider = "wallet"
web_search = "disabled"
[model_providers.wallet]
name = "Wallet"
base_url = "http://%s/v1"
env_key = "WALLET_PROVIDER_KEY"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
%s`, model, c.Listen, headers), nil
}

// Codex exec with a custom Responses provider. Only local function tools are
// priced here. Keep this profile opt-in and separate from the default decoder.
type codexRequest struct {
	responsesBase
	Tools []struct {
		responseFunction
		Tools []responseFunction `json:"tools,omitempty"`
	} `json:"tools,omitempty"`
	Reasoning *struct {
		Effort  string `json:"effort,omitempty"`
		Summary string `json:"summary,omitempty"`
	} `json:"reasoning,omitempty"`
	Text *struct {
		Verbosity string `json:"verbosity,omitempty"`
	} `json:"text,omitempty"`
	Include        []string        `json:"include,omitempty"`
	CacheKey       string          `json:"prompt_cache_key,omitempty"`
	ClientMetadata json.RawMessage `json:"client_metadata,omitempty"`
}

type codexItem struct {
	responseItem
	ID        string `json:"id"`
	Status    string `json:"status"`
	Phase     string `json:"phase"`
	Namespace string `json:"namespace"`
	Encrypted string `json:"encrypted_content"`
	Summary   []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"summary"`
}

func (r *codexRequest) valid() bool {
	if !toolChoice(r.ToolChoice) || len(r.Include) > 1 || len(r.Include) == 1 && r.Include[0] != "reasoning.encrypted_content" {
		return false
	}
	// Client-local telemetry and workspace identifiers need not reach the provider.
	r.ClientMetadata = nil
	for _, tool := range r.Tools {
		switch tool.Type {
		case "function":
			if !validFunction(tool.functionDefinition) || tool.Tools != nil {
				return false
			}
		case "namespace":
			if !validID(tool.Name) || len(tool.Tools) == 0 || tool.Strict != nil || tool.Parameters != nil {
				return false
			}
			for _, f := range tool.Tools {
				if f.Type != "function" || !validFunction(f.functionDefinition) {
					return false
				}
			}
		default:
			return false
		}
	}
	if isString(r.Input) {
		return true
	}
	var items []codexItem
	if !decodeRequest(bytes.NewReader(r.Input), &items) || len(items) == 0 {
		return false
	}
	for _, i := range items {
		if i.ID != "" && !validID(i.ID) {
			return false
		}
		if i.Type == "reasoning" {
			if i.Encrypted == "" || i.Role != "" || i.Name != "" || i.Arguments != nil || i.CallID != "" || i.Content != nil || i.Output != nil || i.Namespace != "" || i.Phase != "" {
				return false
			}
			for _, s := range i.Summary {
				if s.Type != "summary_text" {
					return false
				}
			}
			continue
		}
		if i.Encrypted != "" || i.Summary != nil || !i.responseItem.valid() {
			return false
		}
		if i.Namespace != "" && (i.Type != "function_call" || !validID(i.Namespace)) {
			return false
		}
		if i.Phase != "" && (i.Role != "assistant" || (i.Phase != "commentary" && i.Phase != "final_answer")) {
			return false
		}
	}
	return true
}
