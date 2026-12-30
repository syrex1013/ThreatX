package traffic

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestClassifyHoneypotBannersAndMarkers(t *testing.T) {
	cases := []struct {
		name    string
		obs     HoneypotObservation
		vendor  string
		minConf string
	}{
		{
			name:    "cowrie default banner",
			obs:     HoneypotObservation{Banner: "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"},
			vendor:  "cowrie",
			minConf: "high",
		},
		{
			name:    "cowrie marker in body",
			obs:     HoneypotObservation{Status: 200, Body: "powered by cowrie honeypot"},
			vendor:  "cowrie",
			minConf: "medium",
		},
		{
			name:    "threatxpot marker",
			obs:     HoneypotObservation{Headers: map[string]string{"Server": "ThreatXPot"}, Body: "welcome"},
			vendor:  "threatxpot",
			minConf: "high",
		},
		{
			name:    "emulated ssh banner",
			obs:     HoneypotObservation{Banner: "SSH-2.0-libssh_0.7.0"},
			vendor:  "emulated-ssh",
			minConf: "high",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := ClassifyHoneypot(tc.obs)
			for _, m := range ms {
				if m.Vendor != tc.vendor {
					continue
				}
				if m.Confidence != tc.minConf && !(tc.minConf == "medium" && m.Confidence == "high") {
					t.Fatalf("confidence=%s want >= %s", m.Confidence, tc.minConf)
				}
				if len(m.Evidence) == 0 {
					t.Fatal("empty evidence")
				}
				return
			}
			t.Fatalf("vendor %s not found in %+v", tc.vendor, ms)
		})
	}
}

func TestClassifyHoneypotIgnoresPlainServices(t *testing.T) {
	if ms := ClassifyHoneypot(HoneypotObservation{Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"}); len(ms) != 0 {
		t.Fatalf("plain ssh banner flagged: %+v", ms)
	}
	if ms := ClassifyHoneypot(HoneypotObservation{Status: 200, Body: "ordinary web page"}); len(ms) != 0 {
		t.Fatalf("plain page flagged: %+v", ms)
	}
}

func TestPreWorkerCheckReadsStoredAssetMetadata(t *testing.T) {
	fp := AnalyzeResponse(200, map[string]string{"Server": "cowrie"}, "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2")
	if len(fp.Honeypot) == 0 {
		t.Fatalf("no honeypot finding: %+v", fp)
	}
	extra := fp.AssetExtra()
	extra["labels"] = fp.Labels // in-process []string form
	a := PreWorkerCheck(extra)
	if !a.Detected || a.Confidence == "" || len(a.Vendors) == 0 || len(a.Evidence) == 0 {
		t.Fatalf("assessment=%+v extra=%+v", a, extra)
	}
	if !strings.Contains(a.Warning, "honeypot/deception") {
		t.Fatalf("warning=%q", a.Warning)
	}
	if PreWorkerCheck(map[string]any{}).Detected {
		t.Fatal("empty metadata flagged")
	}
}

func TestProbeHoneypotBoundedActive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\r\n"))
		c.Close()
	}()
	addr := ln.Addr().(*net.TCPAddr)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	res := ProbeHoneypot(context.Background(), dial, "127.0.0.1", addr.Port, 2*time.Second)
	if !res.Open || res.Error != "" || len(res.Findings) == 0 {
		t.Fatalf("probe result=%+v", res)
	}
	if res.Findings[0].Vendor != "cowrie" {
		t.Fatalf("findings=%+v", res.Findings)
	}
}
