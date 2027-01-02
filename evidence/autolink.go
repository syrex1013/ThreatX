package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/traffic"
)

var (
	autoURLRe  = regexp.MustCompile("(?i)https?://[^\\s<>\"'`)\\]}]+")
	autoPathRe = regexp.MustCompile(`/[A-Za-z0-9._~%!$&'()*+,;=:@/-]{2,}`)
)

type autoTarget struct {
	host  string
	path  string
	query string
	raw   string
}

type autoCandidate struct {
	meta  traffic.ExchangeMeta
	score int
}

func normalizeAutoHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func normalizeAutoPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

func normalizeAutoQuery(q string) string {
	if q == "" {
		return ""
	}
	values, err := url.ParseQuery(q)
	if err != nil {
		return q
	}
	return values.Encode()
}

func autoLinkText(in db.RecordFindingInput) string {
	return strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
}

func extractAutoTargets(text string) []autoTarget {
	var out []autoTarget
	seen := map[string]bool{}
	for _, raw := range autoURLRe.FindAllString(text, -1) {
		raw = strings.TrimRight(raw, ".,;:!?")
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := normalizeAutoHost(u.Hostname())
		if host == "" {
			continue
		}
		t := autoTarget{host: host, path: normalizeAutoPath(u.EscapedPath()), query: normalizeAutoQuery(u.RawQuery), raw: raw}
		key := t.host + "\x00" + t.path + "\x00" + t.query
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out
}

func extractAutoPaths(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range autoPathRe.FindAllString(text, -1) {
		p := normalizeAutoPath(strings.TrimRight(raw, ".,;:!?"))
		if p == "/" || strings.HasPrefix(p, "//") || len(p) < 3 || seen[p] {
			continue
		}
		// Worker-side filesystem paths quoted in PoC output are not URL paths.
		lower := strings.ToLower(p)
		if strings.HasPrefix(lower, "/app/") || strings.HasPrefix(lower, "/workspace/") ||
			strings.HasPrefix(lower, "/tmp/") || strings.HasPrefix(lower, "/usr/") ||
			strings.HasPrefix(lower, "/etc/") || strings.HasPrefix(lower, "/bin/") ||
			strings.HasPrefix(lower, "/opt/") || strings.HasPrefix(lower, "/var/") {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func scoreAutoExchange(m traffic.ExchangeMeta, targets []autoTarget, pathHints []string, hostMatches func(string) bool) int {
	u, err := url.Parse(m.URL)
	if err != nil || u.Hostname() == "" {
		return 0
	}
	snapHost := normalizeAutoHost(u.Hostname())
	snapPath := normalizeAutoPath(u.EscapedPath())
	snapQuery := normalizeAutoQuery(u.RawQuery)
	best := 0
	for _, t := range targets {
		if t.host != snapHost {
			continue
		}
		score := 0
		if snapPath == t.path {
			score = 80
			if t.query != "" && t.query == snapQuery {
				score = 100
			}
			if t.raw != "" && strings.TrimRight(t.raw, "/") == strings.TrimRight(m.URL, "/") {
				score = 110
			}
		}
		if score > best {
			best = score
		}
	}
	if best == 0 && hostMatches(snapHost) {
		for _, p := range pathHints {
			score := 0
			if snapPath == p {
				score = 75
			} else if strings.HasPrefix(snapPath, p+"/") {
				score = 65
			}
			if score > best {
				best = score
			}
		}
	}
	return best
}

func (s *Store) autoTrafficRefs(ctx context.Context, in db.RecordFindingInput, at time.Time) ([]db.TrafficRef, error) {
	if s == nil || s.DB == nil || s.Traffic == nil {
		return nil, nil
	}
	if at.IsZero() {
		at = time.Now()
	}
	text := autoLinkText(in)
	targets := extractAutoTargets(text)
	pathHints := extractAutoPaths(text)

	hostSet := map[string]bool{}
	var hosts []string
	addHost := func(h string) {
		h = normalizeAutoHost(h)
		if h == "" || hostSet[h] {
			return
		}
		hostSet[h] = true
		hosts = append(hosts, h)
	}
	var rootDomains []string
	if len(in.AssetIDs) > 0 {
		assets, err := s.DB.Assets().GetByIDs(in.AssetIDs)
		if err != nil {
			slog.Warn("[evidence] auto-link asset load failed", "finding", in.Summary, "err", err)
		} else {
			for _, a := range assets {
				if a == nil {
					continue
				}
				if a.Type == "root_domain" && strings.TrimSpace(a.Domain) != "" {
					rd := normalizeAutoHost(a.Domain)
					rootDomains = append(rootDomains, rd)
					addHost(rd)
				}
				addHost(a.Domain)
				addHost(a.IP)
				for _, bd := range a.BoundDomains {
					addHost(bd)
				}
				if a.URL != "" {
					if u, err := url.Parse(a.URL); err == nil {
						addHost(u.Hostname())
					}
				}
			}
		}
	}
	for _, t := range targets {
		addHost(t.host)
	}
	if len(hosts) == 0 {
		return nil, nil
	}

	from := at.Add(-7 * 24 * time.Hour).Unix()
	to := at.Add(10 * time.Minute).Unix()
	metas, err := s.Traffic.ExchangesForHosts(ctx, hosts, from, to, 1200)
	if err != nil {
		return nil, err
	}
	hostMatches := func(h string) bool {
		h = normalizeAutoHost(h)
		if hostSet[h] {
			return true
		}
		for _, rd := range rootDomains {
			if h == rd || strings.HasSuffix(h, "."+rd) {
				return true
			}
		}
		return false
	}

	var candidates []autoCandidate
	for _, m := range metas {
		if score := scoreAutoExchange(m, targets, pathHints, hostMatches); score > 0 {
			candidates = append(candidates, autoCandidate{meta: m, score: score})
		}
	}
	// Findings without any explicit URL or path (e.g. browser-only captures)
	// still get recent same-host traffic, capped to avoid noisy bindings.
	if len(candidates) == 0 && len(targets) == 0 && len(pathHints) == 0 {
		for _, m := range metas {
			candidates = append(candidates, autoCandidate{meta: m, score: 1})
		}
		sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].meta.TS > candidates[j].meta.TS })
		if len(candidates) > 2 {
			candidates = candidates[:2]
		}
	} else {
		sort.SliceStable(candidates, func(i, j int) bool {
			if candidates[i].score != candidates[j].score {
				return candidates[i].score > candidates[j].score
			}
			return candidates[i].meta.TS > candidates[j].meta.TS
		})
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	if len(candidates) > 4 {
		candidates = candidates[:4]
	}
	refs := make([]db.TrafficRef, 0, len(candidates))
	seenIDs := map[string]bool{}
	for i, c := range candidates {
		if seenIDs[c.meta.ID] {
			continue
		}
		seenIDs[c.meta.ID] = true
		role := "supporting"
		note := "auto-linked captured traffic on matching host/path"
		if i == 0 {
			role = "proof"
			note = "auto-linked captured traffic on matching host/path"
		}
		if c.score == 1 {
			note = "auto-linked recent captured traffic on finding host"
		}
		refs = append(refs, db.TrafficRef{TrafficID: c.meta.ID, Role: role, Note: note})
	}
	return refs, nil
}

// AutoLinkUnboundFindings backfills deterministic evidence links for existing
// findings that have no bound traffic. It is idempotent and bounded.
func (s *Store) AutoLinkUnboundFindings(ctx context.Context, limit int) (int, error) {
	if s == nil || s.DB == nil || s.Traffic == nil {
		return 0, nil
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT f.id, f.task_id, f.vulnclass, f.name, f.summary, f.evidence, COALESCE(f.asset_ids,'[]'::jsonb), f.created_at
FROM findings f
WHERE NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id)
  AND (COALESCE(f.summary,'')<>'' OR COALESCE(f.evidence,'')<>'')
ORDER BY f.id DESC LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	type row struct {
		id        int64
		input     db.RecordFindingInput
		createdAt time.Time
	}
	var work []row
	for rows.Next() {
		var r row
		var taskID sql.NullInt64
		var assetRaw []byte
		if err := rows.Scan(&r.id, &taskID, &r.input.VulnClass, &r.input.Name, &r.input.Summary, &r.input.Evidence, &assetRaw, &r.createdAt); err != nil {
			rows.Close()
			return 0, err
		}
		if taskID.Valid {
			r.input.TaskID = taskID.Int64
		}
		_ = json.Unmarshal(assetRaw, &r.input.AssetIDs)
		work = append(work, r)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	linked := 0
	for _, r := range work {
		if ctx.Err() != nil {
			return linked, ctx.Err()
		}
		refs, aerr := s.autoTrafficRefs(ctx, r.input, r.createdAt)
		if aerr != nil {
			slog.Warn("[evidence] auto-link backfill candidate lookup failed", "finding_id", r.id, "err", aerr)
			continue
		}
		if len(refs) == 0 {
			continue
		}
		if _, berr := s.Bind(ctx, r.id, refs); berr != nil {
			slog.Warn("[evidence] auto-link backfill bind failed", "finding_id", r.id, "err", berr)
			continue
		}
		linked++
	}
	return linked, nil
}
