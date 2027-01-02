package db

import (
	"encoding/json"
	"strings"
)

func cursorCredentialHint(apiKey string) string {
	raw := strings.TrimSpace(apiKey)
	if raw == "" {
		return "cursor-oauth"
	}
	access := raw
	if strings.HasPrefix(raw, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil {
			for _, k := range []string{"access_token", "access", "accessToken"} {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					access = strings.TrimSpace(v)
					break
				}
			}
		}
	}
	if len(access) >= 4 {
		return "cursor-oauth…" + access[len(access)-4:]
	}
	return "cursor-oauth"
}