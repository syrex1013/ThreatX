//go:build !unix

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const sharedBrowserUsesPipe = false

// startCDPProcess starts Chromium on non-Unix platforms (where ExtraFiles is
// unavailable) using an ephemeral loopback port, deletes DevToolsActivePort
// immediately after reading it, and attaches the CDP client to it.
func startCDPProcess(ctx context.Context, cmd *exec.Cmd, profileDir string, onEvent func(method, sessionID string, params json.RawMessage)) (*cdpConn, <-chan struct{}, error) {
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()

	port, path, err := waitDevToolsPort(ctx, profileDir, exited)
	// Remove DevToolsActivePort immediately so it is not left readable on disk.
	_ = os.Remove(filepath.Join(profileDir, "DevToolsActivePort"))
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, nil, err
	}
	conn, err := dialCDP(ctx, "ws://127.0.0.1:"+port+path, onEvent)
	if err != nil {
		_ = cmd.Process.Kill()
		return nil, nil, fmt.Errorf("connect to the browser: %w", err)
	}
	return conn, exited, nil
}

// startSharedBrowserCDP starts the shared browser's Chromium on non-Unix.
func (b *sharedBrowser) startSharedBrowserCDP(ctx context.Context, cmd *exec.Cmd, profileDir string) (*cdpConn, <-chan struct{}, error) {
	return startCDPProcess(ctx, cmd, profileDir, b.onEvent)
}
