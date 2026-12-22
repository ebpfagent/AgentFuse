// Package codexnative supervises one read-only turn using Codex's ChatGPT login.
package codexnative

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"
)

func RunCLI() int {
	var g guard
	replayPath := flag.String("replay", "", "offline Codex rollout JSONL path, or 'current' for this thread")
	profiles := flag.String("compare", "", "with -replay, compare JSON profiles and analyze serial shell pairs locally")
	flag.Int64Var(&g.Policy.NewTokens, "max-new-tokens", 30000, "uncached input plus output ceiling")
	flag.IntVar(&g.Policy.Retries, "max-retries", 4, "permitted native stream reconnect signals before generation starts (0-5)")
	flag.IntVar(&g.Policy.Cycles, "cycle-repeats", 3, "repeated failed command sequences to flag (2-8)")
	threadID := flag.String("thread-usage", "", "query usage of one native thread ID, or 'current' for CODEX_THREAD_ID")
	status := flag.Bool("status", false, "check ChatGPT plan and Codex quotas without starting a turn")
	dir := flag.String("cwd", ".", "working directory for the read-only turn")
	model := flag.String("model", "", "Codex model (defaults to native selection)")
	timeout := flag.Duration("timeout", 3*time.Minute, "overall deadline including server startup")
	show := flag.Bool("show-answer", false, "print the model answer to stderr (may contain sensitive text)")
	flag.Int64Var(&g.Policy.Tokens, "max-tokens", 1000000, "interrupt at this reported total, including cached input")
	flag.Float64Var(&g.Policy.Reserve, "min-remaining", 20, "minimum remaining percentage in each window")
	flag.Float64Var(&g.Policy.Delta, "max-points", 5, "maximum observed percentage point increase per window")
	flag.IntVar(&g.Policy.Failures, "repeat-failures", 3, "matching failed shell commands before interrupt")
	flag.Parse()
	if flag.NArg() != 0 || *timeout <= 0 || !g.Policy.valid() {
		fmt.Fprintln(os.Stderr, "invalid parameters; provide the prompt on stdin")
		return 2
	}
	if *replayPath != "" && (*status || *threadID != "") || *status && *threadID != "" || *profiles != "" && *replayPath == "" {
		fmt.Fprintln(os.Stderr, "conflicting modes")
		return 2
	}
	if *replayPath != "" {
		comparison, err := loadComparison(*profiles)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		summary, err := replayFile(*replayPath, g.Policy, comparison)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if json.NewEncoder(os.Stdout).Encode(summary) != nil {
			return 1
		}
		return 0
	}
	path, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var prompt string
	if *threadID == "current" {
		*threadID = os.Getenv("CODEX_THREAD_ID")
		if *threadID == "" {
			fmt.Fprintln(os.Stderr, "CODEX_THREAD_ID is unset")
			return 2
		}
	}
	if !*status && *threadID == "" {
		const maxPrompt = 64 << 10
		b, err := io.ReadAll(io.LimitReader(os.Stdin, maxPrompt+1))
		if err != nil || len(b) > maxPrompt || strings.TrimSpace(string(b)) == "" {
			fmt.Fprintln(os.Stderr, "provide a nonempty prompt up to 64 KiB on stdin")
			return 2
		}
		prompt = string(b)
	}
	answer := io.Discard
	if *show {
		answer = os.Stderr
	}
	base, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(base, *timeout)
	defer cancel()
	result, err := Execute(ctx, Options{Dir: path, Model: *model, ThreadID: *threadID, Status: *status, Prompt: prompt, Answer: answer, Policy: g.Policy})
	g.report = result
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	if json.NewEncoder(os.Stdout).Encode(g.report) != nil || err != nil {
		return 1
	}
	if g.Stop != "" || g.Status == "interrupted" {
		return 3
	}
	return 0
}
