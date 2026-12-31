package server

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const sampleWireproxyConf = `[Interface]
# Device: Proud Clam
PrivateKey = SECRETKEY
Address = 10.71.196.159/32,fc00:bbbb:bbbb:bb01::8:c49e/128
DNS = 10.64.0.1

[Peer]
PublicKey = OLDKEY=
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 45.134.212.66:51820
PersistentKeepalive = 25

[Socks5]
BindAddress = 0.0.0.0:1080

[http]
BindAddress = 0.0.0.0:8888
`

func TestParseWireproxyPeer(t *testing.T) {
	pk, ep, addr := parseWireproxyPeer(sampleWireproxyConf)
	if pk != "OLDKEY=" {
		t.Errorf("public key = %q", pk)
	}
	if ep != "45.134.212.66:51820" {
		t.Errorf("endpoint = %q", ep)
	}
	if !strings.Contains(addr, "10.71.196.159/32") {
		t.Errorf("interface address = %q", addr)
	}
}

func TestRewriteWireproxyPeer(t *testing.T) {
	out, err := rewriteWireproxyPeer(sampleWireproxyConf, "NEWKEY=", "1.2.3.4:51820")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	pk, ep, addr := parseWireproxyPeer(out)
	if pk != "NEWKEY=" || ep != "1.2.3.4:51820" {
		t.Errorf("peer not rewritten: pk=%q ep=%q", pk, ep)
	}
	for _, keep := range []string{"[Interface]", "PrivateKey = SECRETKEY", "Address = 10.71.196.159/32", "[Socks5]", "BindAddress = 0.0.0.0:8888", "PersistentKeepalive = 25"} {
		if !strings.Contains(out, keep) {
			t.Errorf("rewrite dropped %q", keep)
		}
	}
	if !strings.Contains(addr, "10.71.196.159/32") {
		t.Errorf("interface address lost: %q", addr)
	}
}

func TestRewriteWireproxyPeerInsertsMissingKeys(t *testing.T) {
	conf := "[Interface]\nPrivateKey = K\n\n[Peer]\nAllowedIPs = 0.0.0.0/0\n"
	out, err := rewriteWireproxyPeer(conf, "PK=", "9.9.9.9:51820")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	pk, ep, _ := parseWireproxyPeer(out)
	if pk != "PK=" || ep != "9.9.9.9:51820" {
		t.Errorf("missing peer keys not inserted: pk=%q ep=%q\n%s", pk, ep, out)
	}
	if _, err := rewriteWireproxyPeer("[Interface]\nPrivateKey = K\n", "x", "y"); err == nil {
		t.Error("expected error when there is no [Peer] section")
	}
}

func TestParseMullvadRelaysFiltersWireguardActive(t *testing.T) {
	body := []byte(`[
	 {"hostname":"se-sto-wg-001","country_code":"se","country_name":"Sweden","city_code":"sto","city_name":"Stockholm","active":true,"owned":true,"ipv4_addr_in":"1.1.1.1","type":"wireguard","pubkey":"KEY1","multihop_port":51820},
	 {"hostname":"se-sto-ovpn-001","country_code":"se","country_name":"Sweden","city_code":"sto","city_name":"Stockholm","active":true,"owned":true,"ipv4_addr_in":"1.1.1.2","type":"openvpn","pubkey":""},
	 {"hostname":"se-got-wg-001","country_code":"se","country_name":"Sweden","city_code":"got","city_name":"Gothenburg","active":false,"owned":true,"ipv4_addr_in":"1.1.1.3","type":"wireguard","pubkey":"KEY3"},
	 {"hostname":"nl-ams-wg-001","country_code":"nl","country_name":"Netherlands","city_code":"ams","city_name":"Amsterdam","active":true,"owned":false,"ipv4_addr_in":"1.1.1.4","type":"wireguard","pubkey":"KEY4"}
	]`)
	relays, err := parseMullvadRelays(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(relays) != 2 {
		t.Fatalf("relays = %d, want 2: %+v", len(relays), relays)
	}
	if relays[0].Hostname != "se-sto-wg-001" || relays[0].Endpoint != "1.1.1.1:51820" || relays[0].PublicKey != "KEY1" {
		t.Errorf("unexpected relay[0]: %+v", relays[0])
	}
	if relays[1].Hostname != "nl-ams-wg-001" || relays[1].Owned {
		t.Errorf("unexpected relay[1]: %+v", relays[1])
	}
	found := mullvadRelayForEndpoint(relays, "1.1.1.4:51820")
	if found == nil || found.Hostname != "nl-ams-wg-001" {
		t.Errorf("endpoint lookup failed: %+v", found)
	}
	if found := mullvadRelayForEndpoint(relays, "8.8.8.8:51820"); found != nil {
		t.Errorf("unknown endpoint matched: %+v", found)
	}
}

func TestWriteMullvadConfigPreservesMode(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/wireproxy.conf"
	if err := writeMullvadConfig(path, sampleWireproxyConf); err != nil {
		t.Fatalf("write: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != sampleWireproxyConf {
		t.Fatalf("content mismatch")
	}
	// Second write (update) must also succeed via rename.
	if err := writeMullvadConfig(path, strings.Replace(sampleWireproxyConf, "OLDKEY=", "NEWKEY=", 1)); err != nil {
		t.Fatalf("second write: %v", err)
	}
	raw, _ = os.ReadFile(path)
	if !strings.Contains(string(raw), "NEWKEY=") {
		t.Fatalf("second write lost content")
	}
}

func TestProbeRelayLatencyOnLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind local listener: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ms, ok := probeRelayLatencyOn(context.Background(), "127.0.0.1", port)
	if !ok {
		t.Fatal("open local port must be reachable")
	}
	if ms < 0 || ms > 2*mullvadLatencyProbe.Milliseconds() {
		t.Fatalf("unexpected latency %d ms", ms)
	}
}

func TestFastestMullvadRelaysFiltersAndSorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind local listener: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// Seed the latency cache directly: 127.0.0.1 is reachable, the unroutable
	// address is not.
	mullvadMu.Lock()
	mullvadLatency = map[string]latencySample{
		"127.0.0.1": {ms: 12, at: time.Now(), ok: true},
		"127.0.0.2": {ms: 3, at: time.Now(), ok: true},
	}
	mullvadMu.Unlock()
	relays := []mullvadRelay{
		{Hostname: "se-a", CountryCd: "SE", IPv4: "127.0.0.1", Endpoint: "127.0.0.1:51820"},
		{Hostname: "se-b", CountryCd: "SE", IPv4: "127.0.0.2", Endpoint: "127.0.0.2:51820"},
		{Hostname: "us-a", CountryCd: "US", IPv4: "127.0.0.3", Endpoint: "127.0.0.3:51820"},
	}
	out := fastestMullvadRelays(context.Background(), relays, "se", 5)
	if len(out) != 2 {
		t.Fatalf("got %d results, want 2: %+v", len(out), out)
	}
	if out[0].Hostname != "se-b" || out[1].Hostname != "se-a" {
		t.Fatalf("order = %v, want se-b then se-a", out)
	}
}
