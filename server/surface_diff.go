package server

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

type surfaceAsset struct {
	Key  string `json:"key"`
	Type string `json:"type"`
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type surfaceFinding struct {
	Key       string `json:"key"`
	VulnClass string `json:"vuln_class"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
}

type surfaceSnapshot struct {
	TaskID   int64            `json:"task_id"`
	Assets   []surfaceAsset   `json:"assets"`
	Findings []surfaceFinding `json:"findings"`
}

type surfaceDiff struct {
	EngagementID      int64            `json:"engagement_id"`
	FromTask          int64            `json:"from_task"`
	ToTask            int64            `json:"to_task"`
	NewAssets         []surfaceAsset   `json:"new_assets"`
	RemovedAssets     []surfaceAsset   `json:"removed_assets"`
	NewFindings       []surfaceFinding `json:"new_findings"`
	ResolvedFindings  []surfaceFinding `json:"resolved_findings"`
	FixedFindings     []surfaceFinding `json:"fixed_findings"`
	RegressedFindings []surfaceFinding `json:"regressed_findings"`
	AssetsFrom        int              `json:"assets_from"`
	AssetsTo          int              `json:"assets_to"`
	FindingsFrom      int              `json:"findings_from"`
	FindingsTo        int              `json:"findings_to"`
}

func (s *Server) surfaceSnapshot(taskID int64) (*surfaceSnapshot, error) {
	pg := s.m.pg
	snap := &surfaceSnapshot{TaskID: taskID, Assets: []surfaceAsset{}, Findings: []surfaceFinding{}}
	rows, err := pg.Query(`SELECT COALESCE(a.type,''), COALESCE(a.domain,''), COALESCE(a.url,''), COALESCE(a.ip,'')
		FROM assets a JOIN tasks t ON a.task_ids @> ARRAY[t.id] WHERE t.id=$1 ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ, domain, url, ip string
		if err := rows.Scan(&typ, &domain, &url, &ip); err != nil {
			rows.Close()
			return nil, err
		}
		name := domain
		if name == "" {
			name = ip
		}
		if name == "" {
			name = url
		}
		snap.Assets = append(snap.Assets, surfaceAsset{
			Key: strings.ToLower(typ + "|" + name), Type: typ, Name: name, URL: url,
		})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	frows, err := pg.Query(`SELECT COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(severity,''), COALESCE(status,'')
		FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	for frows.Next() {
		var vc, name, sev, status string
		if err := frows.Scan(&vc, &name, &sev, &status); err != nil {
			frows.Close()
			return nil, err
		}
		key := strings.ToLower(strings.TrimSpace(vc + "|" + name))
		snap.Findings = append(snap.Findings, surfaceFinding{Key: key, VulnClass: vc, Name: name, Severity: sev, Status: status})
	}
	frows.Close()
	if err := frows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(snap.Assets, func(i, j int) bool { return snap.Assets[i].Key < snap.Assets[j].Key })
	sort.SliceStable(snap.Findings, func(i, j int) bool { return snap.Findings[i].Key < snap.Findings[j].Key })
	return snap, nil
}

func diffSurface(engID int64, from, to *surfaceSnapshot) surfaceDiff {
	d := surfaceDiff{
		EngagementID: engID, FromTask: from.TaskID, ToTask: to.TaskID,
		NewAssets: []surfaceAsset{}, RemovedAssets: []surfaceAsset{},
		NewFindings: []surfaceFinding{}, ResolvedFindings: []surfaceFinding{},
		FixedFindings: []surfaceFinding{}, RegressedFindings: []surfaceFinding{},
		AssetsFrom: len(from.Assets), AssetsTo: len(to.Assets),
		FindingsFrom: len(from.Findings), FindingsTo: len(to.Findings),
	}
	fromAssets := map[string]surfaceAsset{}
	for _, a := range from.Assets {
		fromAssets[a.Key] = a
	}
	toAssets := map[string]surfaceAsset{}
	for _, a := range to.Assets {
		toAssets[a.Key] = a
		if _, ok := fromAssets[a.Key]; !ok {
			d.NewAssets = append(d.NewAssets, a)
		}
	}
	for _, a := range from.Assets {
		if _, ok := toAssets[a.Key]; !ok {
			d.RemovedAssets = append(d.RemovedAssets, a)
		}
	}
	fromFindings := map[string]surfaceFinding{}
	for _, f := range from.Findings {
		fromFindings[f.Key] = f
	}
	toFindings := map[string]surfaceFinding{}
	for _, f := range to.Findings {
		toFindings[f.Key] = f
		if _, ok := fromFindings[f.Key]; !ok {
			d.NewFindings = append(d.NewFindings, f)
		}
	}
	for _, f := range from.Findings {
		toF, stillPresent := toFindings[f.Key]
		if !stillPresent {
			d.ResolvedFindings = append(d.ResolvedFindings, f)
			continue
		}
		wasOpen := f.Status != "fixed" && f.Status != "resolved" && f.Status != "false_positive"
		nowFixed := toF.Status == "fixed" || toF.Status == "resolved"
		if wasOpen && nowFixed {
			d.FixedFindings = append(d.FixedFindings, toF)
		}
		if !wasOpen && toF.Status != "fixed" && toF.Status != "resolved" && toF.Status != "false_positive" {
			d.RegressedFindings = append(d.RegressedFindings, toF)
		}
	}
	return d
}

// surfaceDiffHandler serves GET /api/engagements/{id}/surface-diff, optionally
// with ?from=<taskID>&to=<taskID>; without them it compares the two newest
// tasks of the engagement.
func (s *Server) engagementSurfaceDiff(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	engID, ok := parseEngagementID(w, r)
	if !ok {
		return
	}
	tasks, err := pg.Engagements().EngagementTaskIDs(engID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var fromID, toID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("to")); raw != "" {
		toID, _ = strconv.ParseInt(raw, 10, 64)
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("from")); raw != "" {
		fromID, _ = strconv.ParseInt(raw, 10, 64)
	}
	if toID == 0 && len(tasks) >= 1 {
		toID = tasks[len(tasks)-1]
	}
	if fromID == 0 && len(tasks) >= 2 {
		fromID = tasks[len(tasks)-2]
	}
	if fromID == 0 || toID == 0 || fromID == toID {
		writeErr(w, 400, "engagement needs two tasks, or explicit from and to task ids")
		return
	}
	allowed := map[int64]bool{}
	for _, tid := range tasks {
		allowed[tid] = true
	}
	if !allowed[fromID] || !allowed[toID] {
		writeErr(w, 400, "from/to tasks must belong to this engagement")
		return
	}
	from, err := s.surfaceSnapshot(fromID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	to, err := s.surfaceSnapshot(toID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, diffSurface(engID, from, to))
}
