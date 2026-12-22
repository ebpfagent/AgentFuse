//go:build ignore

// Run from ebpfagent-go with go run scripts/wallet/package_macos.go.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/macho"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	for _, arch := range []string{"arm64", "amd64"} {
		if err := bundle(arch); err != nil {
			panic(err)
		}
	}
}

func bundle(arch string) error {
	name := "ebpfagent-darwin-" + arch
	dir, err := os.MkdirTemp("", "wallet-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for _, entry := range []string{"ebpfagent", "wallet-plugin", "config/wallet.progress.example.yml", "config/wallet.codex.example.yml", "WALLET.md", "docs/task-progress.md", "docs/macos.md", "LICENSE"} {
		path := entry
		mode := int64(0644)
		if entry == "LICENSE" {
			path = "../LICENSE"
		}
		if entry == "ebpfagent" || entry == "wallet-plugin" {
			pkg := "."
			if entry == "wallet-plugin" {
				pkg = "./cmd/wallet-plugin"
			}
			path = filepath.Join(dir, entry)
			cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", path, pkg)
			cmd.Env = append(os.Environ(), "GOOS=darwin", "GOARCH="+arch, "CGO_ENABLED=0")
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				return err
			}
			file, err := macho.Open(path)
			if err != nil {
				return err
			}
			file.Close()
			if file.Type != macho.TypeExec || file.Cpu != map[string]macho.Cpu{"arm64": macho.CpuArm64, "amd64": macho.CpuAmd64}[arch] {
				return fmt.Errorf("wrong architecture for %s", entry)
			}
			mode = 0755
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(entry, ".md") {
			raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		}
		if err := tw.WriteHeader(&tar.Header{Name: name + "/" + entry, Size: int64(len(raw)), Mode: mode}); err != nil {
			return err
		}
		if _, err := tw.Write(raw); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll("tmp/releases", 0755); err != nil {
		return err
	}
	out := "tmp/releases/" + name + ".tar.gz"
	if err := os.WriteFile(out, archive.Bytes(), 0644); err != nil {
		return err
	}
	fmt.Printf("%x  %s\n", sha256.Sum256(archive.Bytes()), out)
	return nil
}
