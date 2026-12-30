package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Honeypot / deception classifier. Passive classification reads an already
// captured response or service banner; the bounded active helper opens one TCP
// connection, reads at most one short banner and sends nothing.

// HoneypotFinding is one deception match with its confidence and evidence.
type HoneypotFinding struct {
	Vendor     string   `json:"vendor"`
	Confidence string   `json:"confidence"` // high | medium
	Evidence   []string `json:"evidence"`
	Protocol   string   `json:"protocol,omitempty"`
}

// HoneypotObservation is the captured input handed to the passive classifier.
type HoneypotObservation struct {
	Status  int
	Headers map[string]string
	Body    string
	Banner  string
}

type honeypotSignature struct {
	vendor  string
	markers []string
	strong  []string
}

var honeypotSignatures = []honeypotSignature{
	{
		vendor: "cowrie",
		markers: []string{
			"cowrie",
			"ssh-2.0-openssh_6.0p1 debian-4+deb7u2",
			"ssh-1.99-openssh_6.0p1 debian-4+deb7u2",
			"ssh-2.0-openssh_5.1p1 debian-5",
			"kex error : no match for method",
		},
		strong: []string{"ssh-2.0-openssh_6.0p1 debian-4+deb7u2"},
	},
	{
		vendor: "threatxpot",
		markers: []string{
			"threatxpot",
			"threatx-pot",
			"x-threatxpot",
		},
		strong: []string{"threatxpot", "threatx-pot"},
	},
	{
		vendor: "emulated-ssh",
		markers: []string{
			"ssh-2.0-libssh_0.7.0",
			"ssh-2.0-paramiko_",
			"ssh-2.0-twisted",
			"ssh-2.0-romsshell_",
		},
		strong: []string{"ssh-2.0-libssh_0.7.0", "ssh-2.0-paramiko_"},
	},
}

// ClassifyHoneypot returns every deception signature that matches the captured
// observation. A strong impossible/default banner or marker is high confidence;
// otherwise two distinct markers are required for high.
func ClassifyHoneypot(o HoneypotObservation) []HoneypotFinding {
	headerText, _ := responseHeaderHaystack(o.Headers)
	bodyText := normalizeFingerprintText(o.Body)
	bannerText := strings.ToLower(strings.TrimSpace(o.Banner))
	hay := headerText + "\n" + bodyText + "\n" + bannerText
	out := make([]HoneypotFinding, 0, 2)
	for _, sig := range honeypotSignatures {
		var evidence []string
		strongHit := false
		for _, m := range sig.markers {
			if !strings.Contains(hay, m) {
				continue
			}
			ev := "body:" + m
			switch {
			case appearsIn(bannerText, m):
				ev = "banner:" + m
			case appearsIn(headerText, m):
				ev = "header:" + m
			}
			evidence = appendUniqueString(evidence, ev)
		}
		for _, m := range sig.strong {
			if strings.Contains(hay, m) {
				if !hasEvidenceSuffix(evidence, m) {
					evidence = appendUniqueString(evidence, "marker:"+m)
				}
				strongHit = true
			}
		}
		if len(evidence) == 0 {
			continue
		}
		conf := "medium"
		if strongHit || len(evidence) >= 2 {
			conf = "high"
		}
		protocol := ""
		if strings.Contains(hay, "ssh-") || strings.Contains(bannerText, "ssh") {
			protocol = "ssh"
		} else if o.Status > 0 && o.Body != "" {
			protocol = "http"
		}
		out = append(out, HoneypotFinding{
			Vendor: sig.vendor, Confidence: conf, Evidence: evidence, Protocol: protocol,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence == "high"
		}
		return out[i].Vendor < out[j].Vendor
	})
	return out
}

// ClassifyServiceBanner classifies a single captured service banner.
func ClassifyServiceBanner(banner string) []HoneypotFinding {
	return ClassifyHoneypot(HoneypotObservation{Banner: banner})
}

func appearsIn(hay, needle string) bool {
	return needle != "" && strings.Contains(hay, needle)
}

func hasEvidenceSuffix(ev []string, marker string) bool {
	for _, e := range ev {
		if strings.HasSuffix(e, ":"+marker) {
			return true
		}
	}
	return false
}

// HoneypotAssessment is the stored-metadata view a worker preflight reads.
type HoneypotAssessment struct {
	Detected   bool     `json:"detected"`
	Confidence string   `json:"confidence,omitempty"`
	Vendors    []string `json:"vendors,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
	Warning    string   `json:"warning,omitempty"`
}

// PreWorkerCheck inspects asset.extra metadata written by the passive ingest
// hook and reports whether the host is flagged as a honeypot/deception target.
// It is a pure read: no network traffic and no state change.
func PreWorkerCheck(extra map[string]any) HoneypotAssessment {
	var a HoneypotAssessment
	if len(extra) == 0 {
		return a
	}
	if raw, ok := extra["honeypot"]; ok && raw != nil {
		// Accept either the structured map we store or a serialized finding list.
		b, err := json.Marshal(raw)
		if err == nil {
			var stored struct {
				Detected   bool              `json:"detected"`
				Confidence string            `json:"confidence"`
				Vendors    []string          `json:"vendors"`
				Evidence   []string          `json:"evidence"`
				Matches    []HoneypotFinding `json:"matches"`
			}
			if json.Unmarshal(b, &stored) == nil {
				a.Detected = stored.Detected
				a.Confidence = stored.Confidence
				a.Vendors = append(a.Vendors, stored.Vendors...)
				a.Evidence = append(a.Evidence, stored.Evidence...)
				for _, m := range stored.Matches {
					if !containsString(a.Vendors, m.Vendor) {
						a.Vendors = append(a.Vendors, m.Vendor)
					}
					a.Evidence = append(a.Evidence, m.Evidence...)
					if m.Confidence == "high" {
						a.Confidence = "high"
					}
					a.Detected = true
				}
			}
		}
	}
	if !a.Detected {
		if labels, ok := extra["labels"]; ok {
			if list, ok := labels.([]any); ok {
				for _, item := range list {
					s, _ := item.(string)
					if strings.HasPrefix(s, "honeypot:") {
						a.Detected = true
						if !strings.HasSuffix(s, ":detected") {
							parts := strings.Split(s, ":")
							if len(parts) >= 2 && !containsString(a.Vendors, parts[1]) {
								a.Vendors = append(a.Vendors, parts[1])
							}
							if len(parts) >= 3 && parts[2] == "high" {
								a.Confidence = "high"
							}
						}
					}
				}
			}
		}
	}
	if !a.Detected {
		return HoneypotAssessment{}
	}
	if a.Confidence == "" {
		a.Confidence = "medium"
	}
	sort.Strings(a.Vendors)
	a.Vendors = dedupeStrings(a.Vendors)
	sort.Strings(a.Evidence)
	a.Evidence = dedupeStrings(a.Evidence)
	a.Warning = fmt.Sprintf("possible honeypot/deception service (%s, confidence %s); %s",
		strings.Join(a.Vendors, ","), a.Confidence, strings.Join(a.Evidence, "; "))
	return a
}

// PreWorkerWarning returns the pre-worker warning text, or "" when the asset is
// not flagged.
func PreWorkerWarning(extra map[string]any) string {
	return PreWorkerCheck(extra).Warning
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := in[:0]
	var last string
	for i, s := range in {
		if i > 0 && s == last {
			continue
		}
		out = append(out, s)
		last = s
	}
	return out
}

// HoneypotDialFunc opens one connection; callers pass the task's target-gated
// and sandbox-scoped dialer.
type HoneypotDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// HoneypotProbeResult is the outcome of one bounded banner check.
type HoneypotProbeResult struct {
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	Open     bool              `json:"open"`
	Banner   string            `json:"banner,omitempty"`
	Findings []HoneypotFinding `json:"findings,omitempty"`
	Error    string            `json:"error,omitempty"`
	Millis   int64             `json:"millis"`
}

// ProbeHoneypot performs a bounded active banner check: one connect, one short
// read (max 2 KiB), no bytes sent, then passive classification of the banner.
func ProbeHoneypot(ctx context.Context, dial HoneypotDialFunc, host string, port int, timeout time.Duration) HoneypotProbeResult {
	r := HoneypotProbeResult{Host: host, Port: port}
	if dial == nil {
		r.Error = "nil dialer"
		return r
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	conn, err := dial(cctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	r.Millis = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer conn.Close()
	r.Open = true
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, rerr := conn.Read(buf)
	if n > 0 {
		r.Banner = strings.TrimRight(string(buf[:n]), "\r\n")
		r.Findings = ClassifyServiceBanner(r.Banner)
	}
	if rerr != nil && n == 0 {
		var nerr net.Error
		if !errors.As(rerr, &nerr) || !nerr.Timeout() {
			// A server that closes immediately is still open and has no banner.
		}
	}
	return r
}
