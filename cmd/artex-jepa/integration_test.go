package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"testing"
	"time"
)

// TestJEPASidecarPredict starts the real Python sidecar on loopback and calls
// /health and /predict. On hosts without PyTorch the script's documented
// deterministic heuristic stub is used; the test never requires torch.
func TestJEPASidecarPredict(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.Command("python3", "jepa_server.py", "--listen", addr)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	base := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("sidecar did not start on loopback: %v stderr=%s", err, stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	body, _ := json.Marshal(map[string]any{"snapshot": map[string]any{
		"goal": "test login flow", "intent": "", "failed_angles": []string{"sqli in id param"},
	}})
	resp, err := http.Post(base+"/predict", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		ModelVersion string `json:"model_version"`
		Hints        []struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		} `json:"hints"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || out.ModelVersion == "" || len(out.Hints) == 0 {
		t.Fatalf("unexpected predict reply: %+v", out)
	}
	if out.Hints[0].Kind != "avoid_dead_end" {
		t.Fatalf("expected dead-end hint, got %+v", out.Hints)
	}
}
