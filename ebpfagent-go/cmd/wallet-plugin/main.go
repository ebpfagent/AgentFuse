//go:build linux || darwin

package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/pkg/agentplugin"
)

func main() {
	origin := flag.String("url", "http://127.0.0.1:8765", "wallet origin")
	state := flag.String("state", "", "private plugin state database path")
	socket := flag.String("control-socket", "", "Agent control Unix socket")
	target := flag.String("target", "", "registered Agent task identity")
	model := flag.String("fallback-model", "", "explicit cheaper model configured in wallet pricing")
	flag.Parse()
	engine, err := agentplugin.Open(*state, *target, *model, agentplugin.UnixController{Path: *socket})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	err = agentplugin.Run(ctx, engine, *origin, os.Getenv("WALLET_SESSION"), os.Getenv("WALLET_SESSION_TOKEN"), func(err error) { log.Printf("plugin action remains unconfirmed: %v", err) })
	if err != nil && ctx.Err() == nil {
		log.Print(err)
	}
}
