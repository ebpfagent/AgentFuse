package agentplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
)

// Run always refreshes the current state. Transient failures never authorize
// resume. Retries back off and actions retain their durable idempotency keys.
func Run(ctx context.Context, e *Engine, origin, session, token string, onError func(error)) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return errors.New("wallet origin must be an HTTP loopback origin")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	poll := func() error {
		request, err := http.NewRequestWithContext(ctx, "GET", origin+"/wallet/status", nil)
		if err != nil {
			return err
		}
		request.Header.Set("X-Wallet-Session", session)
		request.Header.Set("X-Wallet-Token", token)
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return fmt.Errorf("wallet status HTTP %d", response.StatusCode)
		}
		snapshot, err := decodeSnapshot(response.Body)
		if err != nil {
			return err
		}
		return e.Sync(ctx, snapshot)
	}
	delay := time.Second
	for {
		if err := poll(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if onError != nil {
				onError(err)
			}
			delay = min(30*time.Second, delay*2)
		} else {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func decodeSnapshot(body io.Reader) (wallet.RuntimeStatus, error) {
	var snapshot struct {
		State           string               `json:"state"`
		AdmissionReason string               `json:"admission_reason"`
		Pause           *wallet.GatewayPause `json:"pause"`
		Budgets         []struct {
			Key       string `json:"key"`
			Available *int64 `json:"available_micros"`
		} `json:"budgets"`
		Runtime *struct {
			wallet.RuntimeStatus
			StorageFailed *bool `json:"storage_failed"`
		} `json:"runtime"`
	}
	decoder := json.NewDecoder(io.LimitReader(body, 2<<20))
	if err := decoder.Decode(&snapshot); err != nil {
		return wallet.RuntimeStatus{}, err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return wallet.RuntimeStatus{}, errors.New("trailing wallet status data")
	}
	if snapshot.Runtime == nil || snapshot.Runtime.Pauses == nil ||
		snapshot.Runtime.Active == nil || snapshot.Runtime.StorageFailed == nil {
		return wallet.RuntimeStatus{}, errors.New("wallet omitted runtime state")
	}
	runtime := &snapshot.Runtime.RuntimeStatus
	runtime.StorageFailed = *snapshot.Runtime.StorageFailed
	for _, request := range runtime.Active {
		if request.ID == "" {
			return wallet.RuntimeStatus{}, errors.New("wallet omitted active attempt ID")
		}
	}
	switch snapshot.State {
	case "normal", "warning":
	case "budget_exhausted":
		// A fully reserved, still running request is funded. Do not interrupt it
		// merely because its reservation temporarily consumes the remaining budget.
		if len(runtime.Active) == 0 {
			runtime.Pauses = append(runtime.Pauses, wallet.RuntimePause{ID: "budget-global", State: "paused"})
		}
	case "gateway_paused":
		if snapshot.Pause == nil || snapshot.Pause.Attempt == "" {
			return wallet.RuntimeStatus{}, errors.New("wallet omitted gateway pause")
		}
		runtime.Pauses = append(runtime.Pauses, wallet.RuntimePause{ID: "provider-" + snapshot.Pause.Attempt, State: "paused"})
	default:
		return wallet.RuntimeStatus{}, errors.New("wallet omitted or returned unknown admission state")
	}
	switch snapshot.AdmissionReason {
	case "unknown_liability_uncovered", "unknown_liability_limit":
		if len(runtime.Active) == 0 {
			runtime.Pauses = append(runtime.Pauses, wallet.RuntimePause{ID: "liability-global", State: "paused"})
		}
	}
	for _, budget := range snapshot.Budgets {
		if budget.Key == "" || budget.Available == nil {
			return wallet.RuntimeStatus{}, errors.New("wallet omitted budget identity or availability")
		}
		if *budget.Available <= 0 && len(runtime.Active) == 0 {
			runtime.Pauses = append(runtime.Pauses, wallet.RuntimePause{ID: "budget-" + budget.Key, State: "paused"})
		}
	}
	return *runtime, nil
}
