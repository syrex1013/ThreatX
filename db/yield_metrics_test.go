package db

import (
	"fmt"
	"testing"
	"time"
)

func TestYieldMetricsJoinVerifiedFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("yield metrics test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })

	profile := fmt.Sprintf("t-yield-%d", time.Now().UnixNano())
	// Snapshot global counters first: the test DB is shared with other tests,
	// so assertions below are deltas, not absolute counts.
	classBefore := map[string]VulnClassYield{}
	if rows, err := d.YieldByVulnClass(); err == nil {
		for _, r := range rows {
			classBefore[r.VulnClass] = r
		}
	}
	workerVerifiedBefore := int64(0)
	if rows, err := d.YieldByRole(); err == nil {
		for _, r := range rows {
			if r.Worker == "worker" {
				workerVerifiedBefore = r.VerifiedFindings
			}
		}
	}
	taskIDStr := fmt.Sprint(task.ID)
	for _, u := range []LLMUsage{
		{TaskID: taskIDStr, Worker: "worker", ProfileName: profile, Status: "ok", InputTokens: 100, OutputTokens: 50},
		{TaskID: taskIDStr, Worker: "planner", ProfileName: profile, Status: "ok", InputTokens: 10, OutputTokens: 5},
		{TaskID: taskIDStr, Worker: "worker", ProfileName: profile, Status: "error", InputTokens: 1, OutputTokens: 1},
	} {
		if err := d.InsertLLMUsage(&u); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })

	mkFinding := func(class, sev, verif string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,verification_status)
VALUES($1,$2,'n',$3,'s','e','w','[]',$4) RETURNING id`, task.ID, class, sev, verif).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM findings WHERE id=$1`, id) })
		return id
	}
	mkFinding("sqli", "high", "verified")
	mkFinding("sqli", "critical", "unverified")
	mkFinding("xss", "low", "false_positive")

	byProfile, err := d.YieldByProfile()
	if err != nil {
		t.Fatal(err)
	}
	var found *ProfileYield
	for i := range byProfile {
		if byProfile[i].ProfileName == profile {
			found = &byProfile[i]
		}
	}
	if found == nil {
		t.Fatalf("profile %s missing from YieldByProfile: %+v", profile, byProfile)
	}
	if found.Calls != 2 || found.Findings != 3 || found.VerifiedFindings != 1 || found.FalsePositiveFindings != 1 {
		t.Fatalf("yield = %+v, want calls=2 findings=3 verified=1 fp=1", *found)
	}

	byRole, err := d.YieldByRole()
	if err != nil {
		t.Fatal(err)
	}
	workerVerified := int64(-1)
	for _, r := range byRole {
		if r.Worker == "worker" {
			workerVerified = r.VerifiedFindings
		}
	}
	if workerVerified-workerVerifiedBefore != 1 {
		t.Fatalf("worker verified delta = %d, want 1 (before=%d rows: %+v)", workerVerified-workerVerifiedBefore, workerVerifiedBefore, byRole)
	}

	byClass, err := d.YieldByVulnClass()
	if err != nil {
		t.Fatal(err)
	}
	var sqli *VulnClassYield
	for i := range byClass {
		if byClass[i].VulnClass == "sqli" {
			sqli = &byClass[i]
		}
	}
	before := classBefore["sqli"]
	if sqli == nil || sqli.Findings-before.Findings != 2 || sqli.Verified-before.Verified != 1 || sqli.Critical-before.Critical != 1 || sqli.High-before.High != 1 {
		t.Fatalf("sqli yield delta = %+v (before %+v), want +2 findings +1 verified +1 critical +1 high", sqli, before)
	}

	funnel, err := d.VerificationFunnelStats()
	if err != nil {
		t.Fatal(err)
	}
	if funnel.Total < 3 || funnel.Verified < 1 {
		t.Fatalf("funnel = %+v, want total>=3 verified>=1", *funnel)
	}
}
