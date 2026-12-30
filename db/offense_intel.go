package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DeadHost is one cached unreachable host for a task.
type DeadHost struct {
	Host      string    `json:"host"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RouteCatalogEntry is one deduplicated endpoint discovered for a task.
type RouteCatalogEntry struct {
	Method     string `json:"method"`
	URL        string `json:"url"`
	Protocol   string `json:"protocol"`
	Operation  string `json:"operation"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}

// AuthRole is one tracked test identity on a task.
type AuthRole struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
}

// AuthCheck is one recorded access-control observation.
type AuthCheck struct {
	RoleLabel string `json:"role_label"`
	Method    string `json:"method"`
	URL       string `json:"url"`
	Status    int    `json:"status"`
	Outcome   string `json:"outcome"`
}

// HostRatePolicy is the shared pacing state for one task host.
type HostRatePolicy struct {
	Host            string     `json:"host"`
	MinIntervalMS   int        `json:"min_interval_ms"`
	CooldownUntil   *time.Time `json:"cooldown_until,omitempty"`
	Challenges      int        `json:"challenges"`
	BrowserRequired bool       `json:"browser_required"`
}

// OOBCorrelation is one callback token with its originating intent and traffic.
type OOBCorrelation struct {
	Token     string `json:"token"`
	IntentID  int64  `json:"intent_id,omitempty"`
	FindingID int64  `json:"finding_id,omitempty"`
	TrafficID string `json:"traffic_id,omitempty"`
	HitCount  int    `json:"hit_count"`
	Protocol  string `json:"protocol"`
}

// SharedIndicator is one endpoint, cookie, or token reused across an engagement.
type SharedIndicator struct {
	Kind      string `json:"kind"`
	Masked    string `json:"masked"`
	TaskID    int64  `json:"task_id"`
	FindingID int64  `json:"finding_id,omitempty"`
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimPrefix(host, "https://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, ok := strings.Cut(host, ":"); ok && !strings.Contains(host, "]") {
		host = h
	}
	return host
}

// MarkDeadHost caches a host as dead until expiresAt.
func (d *DB) MarkDeadHost(taskID int64, host, reason string, expiresAt time.Time) error {
	host = normalizeHost(host)
	if taskID <= 0 || host == "" {
		return fmt.Errorf("dead host requires task and host")
	}
	if reason == "" {
		reason = "unreachable"
	}
	if expiresAt.IsZero() {
		expiresAt = time.Now().Add(6 * time.Hour)
	}
	_, err := d.Exec(`INSERT INTO task_dead_hosts(task_id, host, reason, expires_at)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (task_id, host) DO UPDATE SET reason=EXCLUDED.reason, expires_at=EXCLUDED.expires_at`,
		taskID, host, reason, expiresAt)
	return err
}

// ListDeadHosts returns hosts whose negative cache entry has not expired.
func (d *DB) ListDeadHosts(taskID int64) ([]DeadHost, error) {
	rows, err := d.Query(`SELECT host, reason, expires_at FROM task_dead_hosts
		WHERE task_id=$1 AND expires_at > now() ORDER BY host`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeadHost{}
	for rows.Next() {
		var h DeadHost
		if err := rows.Scan(&h.Host, &h.Reason, &h.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// UpsertRouteCatalog inserts deduplicated routes for a task.
func (d *DB) UpsertRouteCatalog(taskID int64, entries []RouteCatalogEntry) error {
	for _, e := range entries {
		method := strings.ToUpper(strings.TrimSpace(e.Method))
		if method == "" {
			method = "GET"
		}
		u := strings.TrimSpace(e.URL)
		if taskID <= 0 || u == "" {
			continue
		}
		protocol := e.Protocol
		if protocol == "" {
			protocol = "http"
		}
		confidence := e.Confidence
		if confidence == "" {
			confidence = "heuristic"
		}
		if _, err := d.Exec(`INSERT INTO route_catalog(task_id, method, url, protocol, operation, source, confidence)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (task_id, method, url, operation) DO UPDATE SET source=EXCLUDED.source, confidence=EXCLUDED.confidence`,
			taskID, method, u, protocol, e.Operation, e.Source, confidence); err != nil {
			return err
		}
	}
	return nil
}

// ListRouteCatalog returns the task route catalog, newest first.
func (d *DB) ListRouteCatalog(taskID int64, limit int) ([]RouteCatalogEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`SELECT method, url, protocol, operation, source, confidence
		FROM route_catalog WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RouteCatalogEntry{}
	for rows.Next() {
		var e RouteCatalogEntry
		if err := rows.Scan(&e.Method, &e.URL, &e.Protocol, &e.Operation, &e.Source, &e.Confidence); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EnsureAuthRole creates a role label if it does not exist.
func (d *DB) EnsureAuthRole(taskID int64, label string) (AuthRole, error) {
	label = strings.TrimSpace(label)
	if taskID <= 0 || label == "" {
		return AuthRole{}, fmt.Errorf("auth role requires task and label")
	}
	var role AuthRole
	err := d.QueryRow(`INSERT INTO task_auth_roles(task_id, label) VALUES ($1,$2)
		ON CONFLICT (task_id, label) DO UPDATE SET label=EXCLUDED.label
		RETURNING id, label`, taskID, label).Scan(&role.ID, &role.Label)
	return role, err
}

// RecordAuthSession stores a hashed session marker for a role. Raw cookies are not stored.
func (d *DB) RecordAuthSession(taskID, roleID int64, cookie, headerNames, note string) error {
	sum := sha256.Sum256([]byte(cookie))
	_, err := d.Exec(`INSERT INTO task_auth_sessions(task_id, role_id, cookie_hash, header_names, note)
		VALUES ($1,$2,$3,$4,$5)`, taskID, roleID, hex.EncodeToString(sum[:]), headerNames, note)
	return err
}

// RecordAuthCheck stores one access-control observation.
func (d *DB) RecordAuthCheck(taskID int64, c AuthCheck) error {
	if c.Method == "" {
		c.Method = "GET"
	}
	_, err := d.Exec(`INSERT INTO task_auth_checks(task_id, role_label, method, url, status, outcome)
		VALUES ($1,$2,$3,$4,$5,$6)`, taskID, c.RoleLabel, c.Method, c.URL, c.Status, c.Outcome)
	return err
}

// ListAuthChecks returns recent access-control observations.
func (d *DB) ListAuthChecks(taskID int64, limit int) ([]AuthCheck, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT role_label, method, url, status, outcome FROM task_auth_checks
		WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthCheck{}
	for rows.Next() {
		var c AuthCheck
		if err := rows.Scan(&c.RoleLabel, &c.Method, &c.URL, &c.Status, &c.Outcome); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NoteHostSignal updates shared pacing after a 429 or challenge response.
func (d *DB) NoteHostSignal(taskID int64, host string, status int, retryAfter time.Duration, challenge bool) (HostRatePolicy, error) {
	host = normalizeHost(host)
	var p HostRatePolicy
	p.Host = host
	if taskID <= 0 || host == "" {
		return p, fmt.Errorf("host policy requires task and host")
	}
	err := d.QueryRow(`SELECT min_interval_ms, cooldown_until, challenges, browser_required
		FROM host_rate_policy WHERE task_id=$1 AND host=$2`, taskID, host).
		Scan(&p.MinIntervalMS, &p.CooldownUntil, &p.Challenges, &p.BrowserRequired)
	if err != nil && err != sql.ErrNoRows {
		return p, err
	}
	if status == 429 || challenge {
		if p.MinIntervalMS <= 0 {
			p.MinIntervalMS = 500
		} else {
			p.MinIntervalMS *= 2
		}
		if p.MinIntervalMS > 5000 {
			p.MinIntervalMS = 5000
		}
		wait := retryAfter
		if wait <= 0 {
			wait = time.Duration(p.MinIntervalMS) * time.Millisecond
		}
		if wait > 2*time.Minute {
			wait = 2 * time.Minute
		}
		until := time.Now().Add(wait)
		p.CooldownUntil = &until
		if challenge {
			p.Challenges++
			if p.Challenges >= 2 {
				p.BrowserRequired = true
			}
		}
	}
	_, err = d.Exec(`INSERT INTO host_rate_policy(task_id, host, min_interval_ms, cooldown_until, challenges, browser_required, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (task_id, host) DO UPDATE SET
			min_interval_ms=EXCLUDED.min_interval_ms,
			cooldown_until=EXCLUDED.cooldown_until,
			challenges=EXCLUDED.challenges,
			browser_required=EXCLUDED.browser_required,
			updated_at=now()`,
		taskID, host, p.MinIntervalMS, p.CooldownUntil, p.Challenges, p.BrowserRequired)
	return p, err
}

// GetHostRatePolicy returns the current pacing row, or a zero policy.
func (d *DB) GetHostRatePolicy(taskID int64, host string) (HostRatePolicy, error) {
	host = normalizeHost(host)
	p := HostRatePolicy{Host: host}
	err := d.QueryRow(`SELECT min_interval_ms, cooldown_until, challenges, browser_required
		FROM host_rate_policy WHERE task_id=$1 AND host=$2`, taskID, host).
		Scan(&p.MinIntervalMS, &p.CooldownUntil, &p.Challenges, &p.BrowserRequired)
	if err == sql.ErrNoRows {
		return p, nil
	}
	return p, err
}

// BindOOBOrigin records the intent that issued a callback token.
func (s *AssetStore) BindOOBOrigin(taskID int64, token string, intentID int64) error {
	_, err := s.db.Exec(`UPDATE oob_callbacks SET intent_id=$3 WHERE task_id=$1 AND token=$2`, taskID, token, intentID)
	return err
}

// ListOOBCorrelations returns callback tokens with origin fields.
func (d *DB) ListOOBCorrelations(taskID int64) ([]OOBCorrelation, error) {
	rows, err := d.Query(`SELECT token, COALESCE(intent_id,0), COALESCE(finding_id, correlated_finding_id, 0),
		COALESCE(traffic_id,''), hit_count, protocol
		FROM oob_callbacks WHERE task_id=$1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OOBCorrelation{}
	for rows.Next() {
		var c OOBCorrelation
		if err := rows.Scan(&c.Token, &c.IntentID, &c.FindingID, &c.TrafficID, &c.HitCount, &c.Protocol); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindingOOBCorrelations returns callbacks whose token appears in the finding evidence
// or whose finding_id matches.
func (d *DB) FindingOOBCorrelations(findingID int64) ([]OOBCorrelation, error) {
	f, err := d.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return []OOBCorrelation{}, err
	}
	all, err := d.ListOOBCorrelations(*f.TaskID)
	if err != nil {
		return nil, err
	}
	blob := f.Evidence + "\n" + f.Summary
	out := []OOBCorrelation{}
	for _, c := range all {
		if c.FindingID == findingID || (c.Token != "" && strings.Contains(blob, c.Token)) {
			out = append(out, c)
		}
	}
	return out, nil
}

func indicatorHash(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

func maskSecret(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= 6 {
		return "***"
	}
	return value[:2] + "…" + value[len(value)-2:]
}

// RecordFindingIndicators stores endpoint/cookie/token hashes for a finding and
// returns indicators already seen on another task in the same engagement.
func (d *DB) RecordFindingIndicators(findingID int64) ([]SharedIndicator, error) {
	f, err := d.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return nil, err
	}
	eng, err := d.Engagements().EngagementIDForTask(*f.TaskID)
	if err != nil || eng == nil {
		return []SharedIndicator{}, err
	}
	type item struct{ kind, value string }
	var items []item
	for _, raw := range extractIndicatorValues(f.Evidence + "\n" + f.Summary) {
		items = append(items, raw)
	}
	shared := []SharedIndicator{}
	for _, it := range items {
		hash := indicatorHash(it.value)
		rows, err := d.Query(`SELECT task_id, COALESCE(finding_id,0), masked FROM engagement_indicators
			WHERE engagement_id=$1 AND kind=$2 AND value_hash=$3 AND task_id<>$4`,
			*eng, it.kind, hash, *f.TaskID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var s SharedIndicator
			s.Kind = it.kind
			if err := rows.Scan(&s.TaskID, &s.FindingID, &s.Masked); err != nil {
				rows.Close()
				return nil, err
			}
			shared = append(shared, s)
		}
		rows.Close()
		if _, err := d.Exec(`INSERT INTO engagement_indicators(engagement_id, kind, value_hash, masked, task_id, finding_id)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT DO NOTHING`, *eng, it.kind, hash, maskSecret(it.value), *f.TaskID, findingID); err != nil {
			return nil, err
		}
	}
	return shared, nil
}

func extractIndicatorValues(text string) []struct{ kind, value string } {
	var out []struct{ kind, value string }
	seen := map[string]bool{}
	add := func(kind, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := kind + "\n" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, struct{ kind, value string }{kind, value})
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "cookie:") {
			add("cookie", strings.TrimSpace(line[len("cookie:"):]))
		}
		if strings.Contains(lower, "authorization:") {
			if _, rest, ok := strings.Cut(line, ":"); ok {
				add("token", strings.TrimSpace(rest))
			}
		}
		for _, field := range strings.Fields(line) {
			if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
				if u, err := url.Parse(strings.TrimRight(field, ".,);")); err == nil && u.Host != "" {
					add("endpoint", u.Scheme+"://"+u.Host+u.Path)
				}
			}
		}
	}
	return out
}

// FindingHasHTTPEvidence reports whether a finding has at least one bound traffic snapshot.
func (d *DB) FindingHasHTTPEvidence(findingID int64) (bool, error) {
	var n int
	err := d.QueryRow(`SELECT COUNT(*) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&n)
	return n > 0, err
}
