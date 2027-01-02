package agent

import (
	"strings"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/syrex1013/ThreatX/probe"
)

const toolOutputStripLimit = 12000

// stripToolOutput aggressively removes HTML/CSS/SVG/script boilerplate from
// tool results before they enter the model context. JSON and plain text are
// left intact except for a hard length cap.
func stripToolOutput(res actool.Result) actool.Result {
	if res.IsError || len(res.Content) == 0 {
		return res
	}
	for i, b := range res.Content {
		if b.Type != llm.BlockText || b.Text == "" {
			continue
		}
		text := b.Text
		if looksLikeHTML(text) {
			text = probe.StripBoilerplate("text/html", text)
		}
		if len(text) > toolOutputStripLimit {
			text = text[:toolOutputStripLimit] + "…[truncated]"
		}
		if text != b.Text {
			res.Content[i].Text = text
		}
	}
	return res
}

func looksLikeHTML(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "<!doctype html") || strings.HasPrefix(low, "<html") || strings.HasPrefix(low, "<body") {
		return true
	}
	return strings.Contains(low, "<div") && (strings.Contains(low, "<script") || strings.Contains(low, "<style") || strings.Contains(low, "<svg"))
}
