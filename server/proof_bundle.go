package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/syrex1013/ThreatX/db"
	"github.com/syrex1013/ThreatX/proof"
	"github.com/syrex1013/ThreatX/report"
)

func redactSnapshotBody(s string) string {
	return report.RedactSecrets(s)
}

func redactHead(head string) string {
	head = strings.ReplaceAll(head, "\r\n", "\n")
	var out []string
	for _, line := range strings.Split(head, "\n") {
		name, _, ok := strings.Cut(line, ":")
		if ok {
			ln := strings.ToLower(strings.TrimSpace(name))
			if ln == "authorization" || ln == "cookie" || ln == "set-cookie" || ln == "x-api-key" || ln == "proxy-authorization" {
				out = append(out, strings.TrimSpace(name)+": [redacted]")
				continue
			}
		}
		out = append(out, report.RedactSecrets(line))
	}
	return strings.Join(out, "\n")
}

// buildPocBundle assembles the proof-carrying bundle for a finding, reading
// redacted bound traffic snapshots and the stored deterministic verifier trace.
func (s *Server) buildPocBundle(ctx context.Context, f *db.DBFinding) (*proof.PocBundle, map[string]string, error) {
	if f == nil {
		return nil, nil, fmt.Errorf("finding not found")
	}
	b := &proof.PocBundle{
		FindingID: f.ID, GeneratedAt: time.Now().UTC(),
		CWE: proof.CanonicalCWE(f.VulnClass, f.Name, f.Summary), Severity: f.Severity,
		VerifierTrace: map[string]any{},
	}
	b.Finding = map[string]any{
		"id": f.ID, "task_id": f.TaskID, "node_id": f.NodeID, "vulnclass": f.VulnClass, "name": f.Name,
		"severity": f.Severity, "status": f.Status, "report_state": f.ReportState, "summary": f.Summary,
		"evidence": f.Evidence, "verification_status": f.VerificationStatus, "verification_note": f.VerificationNote,
		"poe_level": f.PoELevel, "report": f.Report, "created_at": f.CreatedAt,
	}
	// CVSS 3.1 vector/score: recover embedded vector else derive from severity.
	vector := cvssVectorRe.FindString(f.Report + " " + f.Refs + " " + f.Summary + " " + f.Evidence)
	if vector == "" {
		vector = proof.DefaultCVSSVector(f.Severity)
	}
	if score, _, err := report.CVSS31Score(vector); err == nil {
		b.CVSSVector, b.CVSSScore = vector, score
	} else if f.CvssScore != nil {
		b.CVSSVector, b.CVSSScore = vector, *f.CvssScore
	}
	// Deterministic verifier trace.
	if raw, err := s.m.pg.GetFindingVerifierTraceRaw(f.ID); err == nil && len(raw) > 0 {
		var trace map[string]any
		if json.Unmarshal(raw, &trace) == nil && len(trace) > 0 {
			b.VerifierTrace = trace
		}
	}
	// Redacted bound traffic snapshots.
	store := s.evidenceStore()
	trafficFiles := map[string]string{}
	if tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && tr != nil {
		for i, binding := range tr.Bindings {
			snap := binding.Snapshot
			bs := proof.BundleTrafficSnapshot{
				SnapshotID: snap.ID, TrafficRef: snap.SourceTrafficID, Role: binding.Role, Note: binding.Note,
				URL: snap.URL, Method: snap.Method, Status: snap.Status,
				ReqHead: redactHead(snap.ReqHead), RespHead: redactHead(snap.RespHead),
			}
			if reqF, _, err := store.OpenBody(snap, "request"); err == nil && reqF != nil {
				raw, _ := io.ReadAll(io.LimitReader(reqF, 2<<20))
				_ = reqF.Close()
				bs.ReqBody = redactSnapshotBody(string(raw))
			}
			if respF, _, err := store.OpenBody(snap, "response"); err == nil && respF != nil {
				raw, _ := io.ReadAll(io.LimitReader(respF, 2<<20))
				_ = respF.Close()
				bs.RespBody = redactSnapshotBody(string(raw))
			}
			b.Traffic = append(b.Traffic, bs)
			trafficFiles[fmt.Sprintf("traffic/%03d-%s.req.txt", i, binding.Role)] = bs.ReqHead + "\n\n" + bs.ReqBody
			trafficFiles[fmt.Sprintf("traffic/%03d-%s.resp.txt", i, binding.Role)] = bs.RespHead + "\n\n" + bs.RespBody
		}
	}
	// Structured replay spec.
	base, trafficRef, _ := s.deterministicBaseRequest(ctx, f)
	spec := proof.ReplaySpec{
		FindingID: f.ID, Verifier: deterministicVerifierClass(f), TrafficRef: trafficRef,
		Method: base.Method, URL: base.URL, Headers: proof.RedactReplayHeaders(base.Headers),
		Body: base.Body,
	}
	if vault := s.m.SessionVault(); vault != nil && f.TaskID != nil {
		spec.Roles = append(spec.Roles, vault.Roles(*f.TaskID)...)
	}
	spec.Roles = append(spec.Roles, "unauth")
	if spec.URL != "" {
		spec.Steps = append(spec.Steps, proof.ReplayStep{
			Method: spec.Method, URL: spec.URL, Headers: spec.Headers, Body: spec.Body,
			Expected: "reproduce " + proof.CanonicalCWE(f.VulnClass, f.Name, f.Summary),
		})
	}
	b.ReplaySpec = spec
	return b, trafficFiles, nil
}

func (s *Server) findingPocBundle(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	bundle, files, err := s.buildPocBundle(r.Context(), f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format == "json" {
		writeJSON(w, 200, bundle)
		return
	}
	if format != "zip" {
		writeErr(w, 400, "format must be json or zip")
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) error {
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = fw.Write(data)
		return err
	}
	bundleJSON, _ := json.MarshalIndent(bundle, "", "  ")
	if err := add("bundle.json", bundleJSON); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	replayJSON, _ := json.MarshalIndent(bundle.ReplaySpec, "", "  ")
	if err := add("replay.json", replayJSON); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	traceJSON, _ := json.MarshalIndent(bundle.VerifierTrace, "", "  ")
	if err := add("verifier_trace.json", traceJSON); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for name, content := range files {
		if err := add(name, []byte(content)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if err := zw.Close(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-poc-bundle.zip"`, id))
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}
