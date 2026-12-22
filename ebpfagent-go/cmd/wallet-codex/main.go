// Command wallet-codex supervises a single read-only Codex turn.
package main

import (
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/internal/codexnative"
	"os"
)

func main() { os.Exit(codexnative.RunCLI()) }
