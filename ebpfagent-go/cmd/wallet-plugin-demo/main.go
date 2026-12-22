// wallet-plugin-demo is a pull adapter skeleton. It writes control suggestions as
// JSON lines for an agent-specific integration; it never changes budgets/models.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/wallet"
)

func main() {
	once := flag.Bool("once", false, "poll once, then exit")
	base := flag.String("url", "http://127.0.0.1:8765", "local wallet gateway")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *base, *once, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, base string, once bool, out io.Writer) error {
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.Scheme != "http" || !net.ParseIP(endpoint.Hostname()).IsLoopback() || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" {
		return errors.New("adapter requires an HTTP loopback origin")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, value any) error {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		r.Header.Set("X-Wallet-Session", os.Getenv("WALLET_SESSION"))
		r.Header.Set("X-Wallet-Token", os.Getenv("WALLET_SESSION_TOKEN"))
		response, err := client.Do(r)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return fmt.Errorf("wallet HTTP %d", response.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(value)
	}
	encoder := json.NewEncoder(out)
	var instance string
	var after uint64
	poll := func() error {
		var page wallet.PluginPage
		path := "/wallet/plugin/events?after=" + strconv.FormatUint(after, 10) + "&instance_id=" + url.QueryEscape(instance)
		if err := get(path, &page); err != nil {
			return err
		}
		if page.Version != 1 {
			return errors.New("unsupported plugin protocol version")
		}
		if instance == "" || page.ResetRequired || instance != page.Instance {
			var status json.RawMessage
			if err := get("/wallet/status", &status); err != nil {
				return err
			}
			if err := encoder.Encode(struct {
				Type  string          `json:"type"`
				State json.RawMessage `json:"state"`
			}{"state_sync", status}); err != nil {
				return err
			}
		} else {
			for _, event := range page.Events {
				// Replace this sink with the Coding Agent's pause/context/model hooks.
				// A 'closed' notification is informational; only the gateway grants access.
				if err := encoder.Encode(event); err != nil {
					return err
				}
			}
		}
		instance, after = page.Instance, page.Cursor
		return nil
	}
	if err := poll(); err != nil || once {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := poll(); err != nil {
				return err
			}
		}
	}
}
