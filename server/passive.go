package server

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/oob"
	"github.com/syrex1013/ThreatX/traffic"
)

// passiveTriggerState deduplicates passive-proxy triggers per task so one
// observed surface does not spawn an intent every time it is recorded.
type passiveTriggerState struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

var passiveState = &passiveTriggerState{seen: map[string]time.Time{}}

const passiveTriggerTTL = 30 * time.Minute

func (p *passiveTriggerState) first(taskID int64, fingerprint string) bool {
	key := strconv.FormatInt(taskID, 10) + "|" + fingerprint
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.seen) > 2000 {
		for k, at := range p.seen {
			if now.Sub(at) > passiveTriggerTTL {
				delete(p.seen, k)
			}
		}
	}
	if at, ok := p.seen[key]; ok && now.Sub(at) < passiveTriggerTTL {
		return false
	}
	p.seen[key] = now
	return true
}

// wirePassiveProxy installs the deterministic proxy auto-triggers and the
// second-order canary scanner on the recording proxy.
func (s *Server) wirePassiveProxy() {
	if s == nil || s.m == nil || s.m.traffic == nil {
		return
	}
	s.m.traffic.SetPassiveObserver(func(tr traffic.PassiveTrigger) {
		s.handlePassiveTrigger(tr)
	})
	s.m.traffic.SetStateTwinObserver(func(ex traffic.PassiveExchange) {
		if s.m == nil || ex.Host == "" {
			return
		}
		for _, t := range s.m.List() {
			if t == nil || t.Store == nil {
				continue
			}
			if !taskMatchesHost(s.m, t, ex.Host) {
				continue
			}
			tid, err := strconv.ParseInt(t.ID, 10, 64)
			if err != nil || tid <= 0 {
				continue
			}
			s.m.traffic.StateTwin().ObservePassive(tid, ex)
		}
	})
	s.m.traffic.SetCanaryScanner(func(text string) []string {
		hits := oob.DefaultCanaryRegistry().Scan(text)
		if len(hits) == 0 {
			return nil
		}
		out := make([]string, 0, len(hits))
		for _, h := range hits {
			out = append(out, h.Canary.Marker)
		}
		return out
	})
}

func (s *Server) handlePassiveTrigger(tr traffic.PassiveTrigger) {
	if s == nil || s.m == nil || tr.Host == "" || tr.Fingerprint == "" {
		return
	}
	for _, t := range s.m.List() {
		if t == nil || t.Store == nil || isTerminalStatus(t.lifecycleSnapshot().Status) {
			continue
		}
		if !taskMatchesHost(s.m, t, tr.Host) {
			continue
		}
		tid, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil || tid <= 0 {
			continue
		}
		if !passiveState.first(tid, tr.Fingerprint) {
			continue
		}
		// Passive triggers must not outrank planner intents (baseline priority 5):
		// cap below the planner band so a noisy proxy signal cannot starve real work.
		priority := 2
		switch strings.ToLower(tr.Severity) {
		case "critical", "high":
			priority = 4
		case "medium":
			priority = 3
		}
		summary := fmt.Sprintf("Passive proxy trigger [%s/%s] on %s %s %s: param=%s evidence=%s",
			tr.Class, tr.Severity, tr.Method, tr.Host, tr.URL, tr.Param, trunc(tr.Evidence, 200))
		payload := map[string]any{
			"summary":         summary,
			"passive_trigger": tr,
			"source":          "passive_proxy",
			"class":           tr.Class,
		}
		id, err := t.Store.AddIntent(payload, priority, nil, "passive-proxy")
		if err != nil {
			continue
		}
		if origin, _ := t.Store.OriginFactID(); origin > 0 {
			_ = t.Store.Link(origin, db.RelDerivedFrom, id)
		}
		t.Notify()
		t.NotifyWorkers()
		if s.engine != nil {
			s.engine.emitActivity(t, db.Activity{
				Worker: "passive-proxy", Kind: "text",
				Summary: fmt.Sprintf("passive trigger [%s] auto-spawned intent #%d on %s", tr.Class, id, tr.Host),
			})
		}
		if ok, cat, reason := HighSignalRoute(tr.Method, tr.URL); ok {
			if dfID := enqueueDepthFirstIntent(t.Store, tid, tr.URL, tr.Method, cat, reason); dfID > 0 {
				t.Notify()
				t.NotifyWorkers()
				if s.engine != nil {
					s.engine.emitActivity(t, db.Activity{
						Worker: "passive-proxy", Kind: "text",
						Summary: fmt.Sprintf("depth-first trigger [%s] auto-spawned verification intent #%d for %s", reason, dfID, tr.URL),
					})
				}
			}
		}
	}
}

func taskMatchesHost(m *Manager, t *Task, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	// Goal/description target URLs.
	for _, raw := range rawHTTPLinkRe.FindAllString(t.Goal+" "+t.Description, 8) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && strings.EqualFold(u.Hostname(), host) {
			return true
		}
	}
	// Explicit task scope domains and discovered task assets.
	if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil && tid > 0 && m.pg != nil {
		if domains, _ := loadTaskSandboxScope(m.pg, tid); len(domains) > 0 {
			for _, d := range domains {
				d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "*."))
				if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
					return true
				}
			}
		}
		if assets := m.Assets(); assets != nil {
			if hosts, err := assets.HostsByTask(tid); err == nil {
				for _, h := range hosts {
					h = strings.ToLower(strings.TrimSpace(h))
					if h != "" && (host == h || strings.HasSuffix(host, "."+h)) {
						return true
					}
				}
			}
		}
	}
	return false
}
