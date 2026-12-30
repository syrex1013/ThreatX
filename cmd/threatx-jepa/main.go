// Command threatx-jepa launches the local, loopback-bound JEPA model sidecar.
// The sidecar is opt-in and answer-only: it returns advisory hints from redacted
// snapshots; THREATX never lets scope, target or C2 decisions depend solely on it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/syrex1013/ThreatX/jepa"
)

// validateListen verifies host:port is loopback-bound.
func validateListen(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid listen address %q: missing port", addr)
	}
	if !jepa.IsLoopbackHost(host) {
		return fmt.Errorf("jepa sidecar must bind loopback, got %q", host)
	}
	return nil
}

func findScript(explicit string) (string, error) {
	candidates := []string{}
	if strings.TrimSpace(explicit) != "" {
		candidates = append(candidates, explicit)
	} else {
		candidates = append(candidates, "jepa_server.py",
			filepath.Join("cmd", "threatx-jepa", "jepa_server.py"))
		if exe, err := os.Executable(); err == nil {
			dir := filepath.Dir(exe)
			candidates = append(candidates,
				filepath.Join(dir, "jepa_server.py"),
				filepath.Join(dir, "..", "cmd", "threatx-jepa", "jepa_server.py"))
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("jepa_server.py not found (searched %s)", strings.Join(candidates, ", "))
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8765", "loopback address to bind (host:port)")
	python := flag.String("python", "python3", "python interpreter")
	script := flag.String("script", "", "path to jepa_server.py")
	model := flag.String("model", "", "optional path to a local PyTorch model file")
	flag.Parse()

	if err := validateListen(*listen); err != nil {
		log.Fatalf("[threatx-jepa] %v", err)
	}
	path, err := findScript(*script)
	if err != nil {
		log.Fatalf("[threatx-jepa] %v", err)
	}
	args := []string{path, "--listen", *listen}
	if strings.TrimSpace(*model) != "" {
		args = append(args, "--model", *model)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, *python, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	log.Printf("[threatx-jepa] starting %s %v", *python, args)
	if err := cmd.Run(); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		log.Fatalf("[threatx-jepa] sidecar exited: %v", err)
	}
}
