package db

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
	"time"
)

func TestReportCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	rs := d.Reports()

	task, err := d.CreateTask("report-crud-task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := d.Engagements().CreateEngagement(EngagementInput{Name: "report-eng-" + time.Now().Format("150405.000"), Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "SQLi", "SQL Injection", "high", "summary", "evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	cvss := 8.1
	if _, err := d.SetFindingTemplateFields(fid, &cvss, "V5", "cond", "res", "CWE-89", "fix it"); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.CvssScore == nil || *f.CvssScore != 8.1 || f.Asvs != "V5" || f.Remediation != "fix it" {
		t.Fatalf("template fields lost: %+v cvss=%v", f, f.CvssScore)
	}
	byIDs, err := d.FindingsByIDs([]int64{fid, 999999999})
	if err != nil || len(byIDs) != 1 || byIDs[0].ID != fid {
		t.Fatalf("FindingsByIDs: %v %v", byIDs, err)
	}
	if got, err := d.FindingsByIDs(nil); err != nil || len(got) != 0 {
		t.Fatalf("FindingsByIDs empty: %v %v", got, err)
	}

	// task-scoped create + get + list
	rep, err := rs.CreateReport(Report{
		Title: "T1", ScopeKind: "task", TaskID: &task.ID, FindingIDs: []int64{fid, fid},
		TargetName: "example.com", TesterName: "Ada",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.FindingIDs) != 1 {
		t.Fatalf("dedupe failed: %v", rep.FindingIDs)
	}
	defer rs.DeleteReport(rep.ID)
	got, err := rs.GetReport(rep.ID)
	if err != nil || got == nil || got.Title != "T1" {
		t.Fatalf("get: %v %v", got, err)
	}
	// engagement-scoped create
	rep2, err := rs.CreateReport(Report{Title: "T2", ScopeKind: "engagement", EngagementID: &eng.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer rs.DeleteReport(rep2.ID)

	list, err := rs.ListReports()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, s := range list {
		if s.ID == rep.ID {
			found++
			if s.FindingCount != 1 {
				t.Fatalf("finding_count=%d want 1", s.FindingCount)
			}
		}
	}
	if found != 1 {
		t.Fatalf("list missing report, found=%d total=%d", found, len(list))
	}

	// patch clears a field via empty-string pointer; nil leaves finding_ids untouched
	empty := ""
	newName := "Ada Lovelace"
	upd, err := rs.UpdateReport(rep.ID, ReportUpdate{TesterName: &newName, ClientName: &empty})
	if err != nil {
		t.Fatal(err)
	}
	if upd.TesterName != "Ada Lovelace" || len(upd.FindingIDs) != 1 {
		t.Fatalf("patch: %+v", upd)
	}
	// clear tester via empty pointer
	upd, err = rs.UpdateReport(rep.ID, ReportUpdate{TesterName: &empty})
	if err != nil || upd.TesterName != "" {
		t.Fatalf("clear patch: %v %+v", err, upd)
	}
	// update finding_ids to empty slice clears selection
	upd, err = rs.UpdateReport(rep.ID, ReportUpdate{FindingIDs: &[]int64{}})
	if err != nil || len(upd.FindingIDs) != 0 {
		t.Fatalf("clear findings: %v %+v", err, upd)
	}

	// invalid cases
	if _, err := rs.CreateReport(Report{Title: "x", ScopeKind: "task", EngagementID: &eng.ID}); !errors.Is(err, ErrReportInvalid) {
		t.Fatalf("bad pairing err=%v", err)
	}
	if _, err := rs.CreateReport(Report{Title: "x", ScopeKind: "task", TaskID: &task.ID, FindingIDs: []int64{999999999}}); !errors.Is(err, ErrReportInvalid) {
		t.Fatalf("bad finding err=%v", err)
	}
	if _, err := rs.CreateReport(Report{Title: "x", ScopeKind: "bogus", TaskID: &task.ID}); !errors.Is(err, ErrReportInvalid) {
		t.Fatalf("bad kind err=%v", err)
	}
	if _, err := rs.UpdateReport(999999999, ReportUpdate{Title: &newName}); !errors.Is(err, ErrReportNotFound) {
		t.Fatalf("update missing err=%v", err)
	}
	if err := rs.DeleteReport(999999999); !errors.Is(err, ErrReportNotFound) {
		t.Fatalf("delete missing err=%v", err)
	}
	if err := rs.DeleteReport(rep.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := rs.GetReport(rep.ID); got != nil {
		t.Fatalf("deleted report still present: %+v", got)
	}

	// verified-for-engagement candidates
	if err := d.SetFindingVerification(fid, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Engagements().AssignTasks(eng.ID, []int64{task.ID}); err != nil {
		t.Fatal(err)
	}
	cands, err := rs.VerifiedFindingsForEngagement(eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].ID != fid {
		t.Fatalf("engagement candidates: %v", cands)
	}
}

func TestReportMigrationUpgrade(t *testing.T) {
	dsn := scratchDSN(t, "reports0029")
	pre := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationsFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() >= "0029_" {
			continue
		}
		data, err := fs.ReadFile(migrationsFS(), e.Name())
		if err != nil {
			t.Fatal(err)
		}
		pre[e.Name()] = &fstest.MapFile{Data: data}
	}
	d0, err := openWithMigrations(dsn, pre)
	if err != nil {
		t.Fatalf("open pre-0029: %v", err)
	}
	task, err := d0.CreateTask("pre0029", "goal", nil, 0, 0)
	if err != nil {
		d0.Close()
		t.Fatal(err)
	}
	fid, err := d0.AddFinding(task.ID, 0, "XSS", "", "low", "s", "e", "w", nil)
	if err != nil {
		d0.Close()
		t.Fatal(err)
	}
	d0.Close()

	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("finding after upgrade: %v %v", f, err)
	}
	if f.VulnClass != "XSS" {
		t.Fatalf("row mutated: %+v", f)
	}
	cvss := 5.0
	if _, err := d.SetFindingTemplateFields(fid, &cvss, "V2", "c", "r", "refs", "rem"); err != nil {
		t.Fatal(err)
	}
	rep, err := d.Reports().CreateReport(Report{Title: "upgraded", ScopeKind: "task", TaskID: &task.ID, FindingIDs: []int64{fid}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Reports().DeleteReport(rep.ID)
	if len(rep.FindingIDs) != 1 {
		t.Fatalf("report findings: %v", rep.FindingIDs)
	}
}
