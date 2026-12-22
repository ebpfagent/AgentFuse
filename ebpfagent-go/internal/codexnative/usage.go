package codexnative

import "errors"

// The account endpoint returns estimated usage grouped by model and effort.
// Request only the specified thread. Never substitute account-wide activity.
type group struct {
	Model  string `json:"model"`
	Effort string `json:"reasoningEffort"`
	Input  *int64 `json:"inputTokens"`
	Cached *int64 `json:"cachedInputTokens"`
	Output *int64 `json:"outputTokens"`
	Total  *int64 `json:"totalTokens"`
}

func (c *client) threadUsage(id string) ([]group, error) {
	var response struct {
		ThreadUsage *struct {
			ThreadID string
			Groups   []group
		}
	}
	if id == "" {
		return nil, errors.New("missing thread ID")
	}
	if err := c.call("account/usage/read", object{"threadId": id}, &response); err != nil {
		return nil, err
	}
	u := response.ThreadUsage
	if u == nil || u.ThreadID != id || len(u.Groups) == 0 {
		return nil, errors.New("no usage available for this thread")
	}
	return u.Groups, nil
}
