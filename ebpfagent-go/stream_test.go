package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
)

func TestIdleStreamCancellation(t *testing.T) {
	cfg, err := settings.LoadConfig("config/config.yml")
	if err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	for range 3 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- runStream(ctx, cfg, r) }()
		time.Sleep(5 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("idle input blocked exit")
		}
		w.Close()
		r.Close()
	}
	if n := runtime.NumGoroutine(); n > before+1 {
		t.Fatalf("goroutines before %d after %d", before, n)
	}
}

func TestBlockedOutputCancellation(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		out := streamFile{ctx, w}
		buf := make([]byte, 4096)
		for {
			if _, err := out.Write(buf); err != nil {
				result <- err
				return
			}
		}
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdout blocked exit")
	}
}
