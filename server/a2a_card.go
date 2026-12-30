package server

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/syrex1013/ThreatX/a2a"
)

// a2aAgentCard serves the A2A agent card (/.well-known/agent-card.json, plus
// the legacy agent.json alias) for one threatx agent — the worker by default,
// any agent via ?agent=<key>. Public by design: agent discovery must work
// before any credential is presented; the RPC endpoint itself stays behind
// the panel JWT (/api/ mux in Handler).
func (s *Server) a2aAgentCard(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "agents unavailable")
		return
	}
	key := r.URL.Query().Get("agent")
	if key == "" {
		key = "worker"
	}
	ag, err := s.m.pg.GetAgentByKey(key)
	if err != nil || ag == nil {
		writeErr(w, 404, "agent not found: "+key)
		return
	}
	desc := strings.TrimSpace(ag.Description)
	if desc == "" {
		desc = "ThreatX " + ag.Role + " agent (" + ag.Key + ")"
	}
	base := a2aBaseURL(r)
	skills := make([]a2a.AgentSkill, 0)
	if names, err := s.m.pg.AgentSkillNames(ag.ID); err == nil {
		for _, n := range names {
			skills = append(skills, a2a.AgentSkill{ID: n, Name: n})
		}
	}
	card := a2a.AgentCard{
		Name:        ag.Name,
		Description: desc,
		SupportedInterfaces: []a2a.AgentInterface{
			{URL: base + "/api/a2a", ProtocolBinding: "JSONRPC", ProtocolVersion: a2a.Version1},
			{URL: base + "/api/a2a", ProtocolBinding: "JSONRPC", ProtocolVersion: a2a.Version03},
		},
		Version:            "1.0.0",
		Capabilities:       a2a.AgentCapabilities{Streaming: true},
		DefaultInputModes:  []string{"text/plain", "application/json"},
		DefaultOutputModes: []string{"text/plain", "application/json"},
		Skills:             skills,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(card)
}

// a2aBaseURL resolves the public base URL for card interface links. The env
// override wins (reverse-proxy deployments); otherwise the request's own
// scheme (X-Forwarded-Proto aware) and host.
func a2aBaseURL(r *http.Request) string {
	if u := strings.TrimSuffix(os.Getenv("THREATX_A2A_BASE_URL"), "/"); u != "" {
		return u
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = strings.Split(p, ",")[0]
	}
	return scheme + "://" + r.Host
}
