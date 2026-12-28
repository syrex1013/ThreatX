package protocols

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFifteenAdaptersAndSafeProbe(t *testing.T) {
	ads := Adapters()
	if len(ads) != 15 {
		t.Fatalf("expected 15 adapters, got %d", len(ads))
	}
	seen := map[string]bool{}
	for _, a := range ads {
		if a.Name == "" || len(a.DefaultPorts) == 0 || !a.SafeReadOnly {
			t.Fatalf("bad adapter: %+v", a)
		}
		if seen[a.Name] {
			t.Fatalf("duplicate %s", a.Name)
		}
		seen[a.Name] = true
	}
	if _, ok := Lookup("MQTT"); !ok {
		t.Fatal("lookup mqtt failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("+PONG\r\n"))
			}(c)
		}
	}()
	res, err := Probe(context.Background(), nil, "redis", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Reachable || !strings.Contains(res.Banner, "PONG") {
		t.Fatalf("unexpected result: %+v", res)
	}
	if _, err := Probe(context.Background(), nil, "nope", ln.Addr().String(), time.Second); err == nil {
		t.Fatal("expected unknown protocol error")
	}
}
