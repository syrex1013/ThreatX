// Command threatx-c2 runs a loopback C2 listener for the native payload lab.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/syrex1013/ThreatX/c2"
)

func main() {
	bind := flag.String("bind", "127.0.0.1:0", "listen address")
	mode := flag.String("mode", c2.EgressDirect, "egress mode: direct|proxy|tunnel")
	token := flag.String("token", "", "shared token (random when empty)")
	payload := flag.Bool("payload", false, "print payload generation metadata and exit")
	platform := flag.String("platform", "bash", "payload platform")
	callback := flag.String("callback", "", "callback URL for payload generation")
	implantID := flag.String("implant", "i1", "implant id for payload generation")
	flag.Parse()

	if *payload {
		if *callback == "" {
			fmt.Fprintln(os.Stderr, "-callback is required with -payload")
			os.Exit(2)
		}
		art, err := c2.GeneratePayload(c2.PayloadSpec{ImplantID: *implantID, Platform: *platform, Callback: *callback}, *token)
		if err != nil {
			log.Fatal(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(art)
		return
	}
	if err := c2.ValidateEgressMode(*mode); err != nil {
		log.Fatal(err)
	}
	l, err := c2.NewListener(*bind, *token, *mode)
	if err != nil {
		log.Fatal(err)
	}
	addr, err := l.Start()
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("threatx-c2 listening on %s (mode=%s)", addr, *mode)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = ctx
	if err := l.Close(); err != nil {
		log.Printf("close: %v", err)
	}
}
