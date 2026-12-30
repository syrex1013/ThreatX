package server

import (
	"github.com/syrex1013/ThreatX/agent"
)

// settingAgentLanguage stores the language agents use for natural-language
// output: auto (default), en, pl, tr, vi or zh-CN.
const settingAgentLanguage = "agent_language"

func (s *Server) agentLanguageCode() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "auto"
	}
	v, _, _ := s.m.pg.GetSetting(settingAgentLanguage)
	code, ok := agent.NormalizeAgentLanguage(v)
	if !ok {
		return "auto"
	}
	return code
}

func (s *Server) installAgentLanguageResolver() {
	agent.SetAgentLanguageResolver(func() string {
		return s.agentLanguageCode()
	})
}
