package server

import (
	"log/slog"

	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/notify"

	"golang.org/x/net/html"
)

// defaultBugBountyPassword is the user-directed shared test-account password
// for scout-created Bugcrowd/HackerOne accounts; override via env. It lives
// only here and is sealed into task_credentials rows; never returned by API.
const defaultBugBountyPassword = "P1WSSw@rd"

func bugBountyPassword() string {
	if v := os.Getenv("THREATX_BUGBOUNTY_PASSWORD"); v != "" {
		return v
	}
	return defaultBugBountyPassword
}

func disableProgramFetch() bool {
	return os.Getenv("THREATX_DISABLE_PROGRAM_FETCH") == "1"
}

func (s *Server) fetchProgramIntoEngagement(ctx context.Context, id int64) {
	es := s.engagementStore()
	if es == nil {
		return
	}
	eng, err := es.GetEngagement(id)
	if err != nil || eng == nil || !eng.BugBounty || eng.ProgramURL == "" {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if disableProgramFetch() {
		if err := es.SetEngagementProgramFetch(id, "", nil, now, "program fetch disabled by THREATX_DISABLE_PROGRAM_FETCH"); err != nil {
			slog.Info(fmt.Sprintf("[program-fetch] engagement %d disabled-record: %v", id, err))
		}
		return
	}
	body, err := fetchProgramPage(ctx, eng.ProgramURL)
	if err != nil {
		msg := truncateRunes(notify.RedactTransportError(err), 300)
		slog.Info(fmt.Sprintf("[program-fetch] engagement %d fetch failed: %v", id, err))
		if serr := es.SetEngagementProgramFetch(id, "", nil, now, msg); serr != nil {
			slog.Info(fmt.Sprintf("[program-fetch] engagement %d record error: %v", id, serr))
		}
		return
	}
	text := extractProgramText(body)
	hosts := extractProgramHosts(body, text, eng.ProgramPlatform)
	if err := es.SetEngagementProgramFetch(id, text, hosts, now, ""); err != nil {
		slog.Info(fmt.Sprintf("[program-fetch] engagement %d store: %v", id, err))
	}
}

func fetchProgramPage(ctx context.Context, rawURL string) ([]byte, error) {
	client := notify.NewGuardedClient(20 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "THREATX-program-fetch/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("program page returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2<<20))
}

func extractProgramText(htmlBytes []byte) string {
	doc, err := html.Parse(strings.NewReader(string(htmlBytes)))
	if err != nil {
		return ""
	}
	var b strings.Builder
	var walk func(*html.Node, bool)
	walk = func(n *html.Node, skip bool) {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style") {
			skip = true
		}
		if n.Type == html.TextNode && !skip {
			b.WriteString(n.Data)
			b.WriteString(" ")
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, skip)
		}
	}
	walk(doc, false)
	text := strings.Join(strings.Fields(b.String()), " ")
	return truncateRunes(text, 65536)
}

var programHostRe = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|co|ai)\b`)

func extractProgramHosts(htmlBytes []byte, text string, platform string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(host string) {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if !strings.Contains(host, ".") {
			return
		}
		if host == "bugcrowd.com" || strings.HasSuffix(host, ".bugcrowd.com") || host == "hackerone.com" || strings.HasSuffix(host, ".hackerone.com") {
			return
		}
		if seen[host] {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	if doc, err := html.Parse(strings.NewReader(string(htmlBytes))); err == nil {
		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode {
				for _, a := range n.Attr {
					if a.Key == "href" {
						if u, err := url.Parse(a.Val); err == nil && u.Host != "" {
							add(u.Hostname())
						}
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
	}
	for _, m := range programHostRe.FindAllString(strings.ToLower(text), -1) {
		add(m)
	}
	sort.Strings(out)
	if len(out) > 200 {
		out = out[:200]
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func (s *Server) seedBugBountyCredentialsForTask(ctx context.Context, taskID int64, eng *db.Engagement) {
	if eng == nil || !eng.BugBounty || s.m == nil || s.m.PG() == nil {
		return
	}
	pw := bugBountyPassword()
	seed := func(domain, username string) {
		if _, err := s.m.PG().UpsertTaskCredential(taskID, db.TaskCredentialInput{
			Domain: domain, Username: username, Password: pw, Source: "user", Note: "bugbounty engagement auto-seed",
		}); err != nil {
			slog.Info(fmt.Sprintf("[program-fetch] seed credential task=%d domain=%s: %v", taskID, domain, err))
		}
	}
	if u := strings.TrimSpace(eng.HackerOneUsername); u != "" {
		seed("wearehackerone.com", u+"@wearehackerone.com")
	}
	if u := strings.TrimSpace(eng.BugcrowdUsername); u != "" {
		seed("bugcrowdninja.com", u+"@bugcrowdninja.com")
	}
}

func (s *Server) seedBugBountyCredentialsForEngagement(ctx context.Context, eng *db.Engagement) {
	if eng == nil || !eng.BugBounty {
		return
	}
	es := s.engagementStore()
	if es == nil {
		return
	}
	ids, err := es.EngagementTaskIDs(eng.ID)
	if err != nil {
		slog.Info(fmt.Sprintf("[program-fetch] engagement %d task ids: %v", eng.ID, err))
		return
	}
	for _, taskID := range ids {
		s.seedBugBountyCredentialsForTask(ctx, taskID, eng)
	}
}

// truncateRunes cuts s to at most n runes.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
