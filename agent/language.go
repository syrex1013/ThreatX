package agent

import (
	"fmt"
	"strings"
	"sync"
)

// AgentLanguageInfo describes one selectable agent output language.
type AgentLanguageInfo struct {
	Code  string
	Label string
	Name  string
}

// SupportedAgentLanguages lists the languages that can be forced for agent
// natural-language output. "auto" keeps the model's default behavior.
var SupportedAgentLanguages = []AgentLanguageInfo{
	{Code: "auto", Label: "Auto (default)", Name: "auto"},
	{Code: "en", Label: "English", Name: "English"},
	{Code: "pl", Label: "Polski", Name: "Polish (polski)"},
	{Code: "tr", Label: "Türkçe", Name: "Turkish (Türkçe)"},
	{Code: "vi", Label: "Tiếng Việt", Name: "Vietnamese (Tiếng Việt)"},
	{Code: "zh-CN", Label: "简体中文", Name: "Simplified Chinese (简体中文)"},
}

// NormalizeAgentLanguage canonicalizes a language code from settings. It
// returns ("auto", true) when value is empty.
func NormalizeAgentLanguage(value string) (string, bool) {
	v := strings.TrimSpace(strings.ToLower(value))
	if v == "" || v == "auto" {
		return "auto", true
	}
	// Accept common region variants and return the canonical code.
	v = strings.ReplaceAll(v, "_", "-")
	switch v {
	case "en", "en-us", "en-gb":
		return "en", true
	case "pl", "pl-pl":
		return "pl", true
	case "tr", "tr-tr":
		return "tr", true
	case "vi", "vi-vn":
		return "vi", true
	case "zh", "zh-cn", "zh-hans", "zh-hans-cn":
		return "zh-CN", true
	}
	return "", false
}

func languageDisplayName(code string) string {
	for _, l := range SupportedAgentLanguages {
		if l.Code == code {
			return l.Name
		}
	}
	return ""
}

// AgentLanguageBlock returns the system-prompt block for a language code, or
// "" for auto/unknown.
func AgentLanguageBlock(code string) string {
	canonical, ok := NormalizeAgentLanguage(code)
	if !ok || canonical == "auto" {
		return ""
	}
	name := languageDisplayName(canonical)
	if name == "" {
		return ""
	}
	return fmt.Sprintf("\n\n[Agent output language: %s]\nAlways write all natural-language prose in %s: replies, intent summaries, facts, findings, reports, explanations and status messages. Keep code, shell commands, URLs, HTTP headers/payloads, tool names, identifiers, and quoted evidence/response text verbatim in their original language; do not translate or alter evidence quotes.", name, name)
}

var (
	languageMu       sync.RWMutex
	languageResolver func() string
)

// SetAgentLanguageResolver installs a live resolver read for every new agent
// prompt/run. The server wires this to the persisted settings row, so changing
// the language in System Settings applies to subsequent agent runs immediately.
func SetAgentLanguageResolver(fn func() string) {
	languageMu.Lock()
	defer languageMu.Unlock()
	languageResolver = fn
}

// CurrentAgentLanguage returns the canonical code currently configured.
func CurrentAgentLanguage() string {
	languageMu.RLock()
	fn := languageResolver
	languageMu.RUnlock()
	if fn == nil {
		return "auto"
	}
	code, ok := NormalizeAgentLanguage(fn())
	if !ok {
		return "auto"
	}
	return code
}

// WithAgentLanguageBlock appends the configured language instruction to a
// system prompt. It is a no-op for auto and is idempotent per prompt slice.
func WithAgentLanguageBlock(system []string) []string {
	block := AgentLanguageBlock(CurrentAgentLanguage())
	if block == "" {
		return system
	}
	for _, s := range system {
		if strings.Contains(s, "[Agent output language:") {
			return system
		}
	}
	out := make([]string, 0, len(system)+1)
	out = append(out, system...)
	out = append(out, block)
	return out
}
