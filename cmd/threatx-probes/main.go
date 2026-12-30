// Command threatx-probes exposes the raw-wire desync, WAF differential and
// synchronized race primitives as a standalone compiled tool.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/probe"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: threatx-probes <desync_probe|waf_differential|race> -url URL [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	rawURL := fs.String("url", "", "target URL")
	rounds := fs.Int("rounds", 5, "race rounds (1..25)")
	width := fs.Int("width", 10, "race width (2..50)")
	_ = fs.Parse(os.Args[2:])
	if strings.TrimSpace(*rawURL) == "" {
		fmt.Fprintln(os.Stderr, "-url is required")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	switch cmd {
	case "desync_probe":
		ex, err := probe.Desync(ctx, nil, *rawURL)
		if err != nil {
			fail(err)
		}
		_ = enc.Encode(map[string]any{"exchanges": ex, "framing_differ": probe.FramingDiffer(ex)})
	case "waf_differential":
		client := &http.Client{Timeout: 20 * time.Second}
		d, err := probe.WAFDifferential(ctx, client, *rawURL)
		if err != nil {
			fail(err)
		}
		_ = enc.Encode(d)
	case "race":
		client := &http.Client{Timeout: 20 * time.Second}
		res, err := probe.Race(ctx, client, probe.RaceRequest{Method: "GET", URL: *rawURL}, *rounds, *width, nil)
		if err != nil {
			fail(err)
		}
		_ = enc.Encode(res)
	default:
		fail(fmt.Errorf("unknown subcommand %q", cmd))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "threatx-probes:", err)
	os.Exit(1)
}
