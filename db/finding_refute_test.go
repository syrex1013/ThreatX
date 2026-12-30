package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeVulnToken(t *testing.T) {
	cases := map[string]string{
		"Command-Injection":       "command_injection",
		"SQL injection":           "sql_injection",
		"  SSRF!":                 "ssrf",
		"os_command_injection":    "os_command_injection",
		"Open Redirect ( GET )70": "open_redirect_get_70",
	}
	for in, want := range cases {
		if got := normalizeVulnToken(in); got != want {
			t.Errorf("normalizeVulnToken(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContainsTokenBoundary(t *testing.T) {
	if !containsToken(normalizeVulnToken("60+ command-injection payload variants"), "command_injection") {
		t.Error("command_injection token not matched")
	}
	if containsToken(normalizeVulnToken("forced browsing"), "rce") {
		t.Error("substring match leaked: 'forced' matched 'rce'")
	}
	if containsToken(normalizeVulnToken("no cmdi"), "cmd") {
		t.Error("partial token matched")
	}
}

func TestRefutesVulnClass(t *testing.T) {
	fact := "api root is a static health responder: 60+ command-injection payload variants all returned byte-identical baseline"
	if !refutesVulnClass(normalizeVulnToken(fact), "command_injection") {
		t.Error("family alias command_injection not refuted")
	}
	if !refutesVulnClass(normalizeVulnToken(fact), "cmdi") {
		t.Error("family alias cmdi not refuted")
	}
	if refutesVulnClass(normalizeVulnToken("sql injection is not present"), "cmdi") {
		t.Error("wrong family refuted")
	}
	if refutesVulnClass(normalizeVulnToken("nothing relevant"), "cmdi") {
		t.Error("unrelated fact refuted a finding")
	}
	if !refutesVulnClass(normalizeVulnToken("60 variants identical: cmdi disproven"), "cmdi") {
		t.Error("same-class token not refuted")
	}
	if refutesVulnClass("", "cmdi") {
		t.Error("empty fact text refuted a finding")
	}
	if refutesVulnClass(normalizeVulnToken("identical baseline"), "") {
		t.Error("empty vulnclass refuted by anything")
	}
}

func refuteTestTask(t *testing.T, d *DB) (*Task, func()) {
	t.Helper()
	task, err := d.CreateTask("refute fixture", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}
	return task, cleanup
}

func TestRecordFindingSeverityCap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cleanup := refuteTestTask(t, d)
	defer cleanup()
	exp := d.Exploration(task.ExplorationID)

	recHigh, err := exp.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "cmdi", Name: "n1", Severity: "high", Summary: "s", Evidence: "e"})
	if err != nil {
		t.Fatal(err)
	}
	if recHigh.SeverityNote == "" {
		t.Error("severity note missing for capped finding")
	}
	recLow, err := exp.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "cmdi", Name: "n2", Severity: "low", Summary: "s", Evidence: "e"})
	if err != nil {
		t.Fatal(err)
	}
	if recLow.SeverityNote != "" {
		t.Error("severity note set for uncapped severity")
	}
	var sev, capped string
	if err := d.QueryRow(`SELECT severity, severity_capped_from FROM findings WHERE id=$1`, recHigh.FindingID).Scan(&sev, &capped); err != nil {
		t.Fatal(err)
	}
	if sev != "medium" || capped != "high" {
		t.Fatalf("cap not applied: severity=%q capped_from=%q", sev, capped)
	}
	// Verification at POE L3 restores the model-reported severity.
	if err := d.SetFindingVerification(recHigh.FindingID, VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT severity, severity_capped_from FROM findings WHERE id=$1`, recHigh.FindingID).Scan(&sev, &capped); err != nil {
		t.Fatal(err)
	}
	if sev != "high" || capped != "" {
		t.Fatalf("cap not restored on verified: severity=%q capped_from=%q", sev, capped)
	}
	// Low-severity findings are untouched by the cap.
	var lowSev string
	if err := d.QueryRow(`SELECT severity FROM findings WHERE id=$1`, recLow.FindingID).Scan(&lowSev); err != nil {
		t.Fatal(err)
	}
	if lowSev != "low" {
		t.Fatalf("low severity mutated: %q", lowSev)
	}
}

func refuteTestAsset(t *testing.T, d *DB, marker string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO assets(type,url,service_type,domain,root_domain,last_seen)
		VALUES ('service',$1,'http',$2,$2,now()) RETURNING id`, "https://"+marker+"/", marker).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRefuteFindingsByDeadEnd(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cleanup := refuteTestTask(t, d)
	defer cleanup()
	exp := d.Exploration(task.ExplorationID)
	stamp := fmt.Sprintf("refute%d.invalid", time.Now().UnixNano())
	assetA := refuteTestAsset(t, d, stamp)
	assetB := refuteTestAsset(t, d, "b-"+stamp)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{assetA, assetB}) })

	cmdi, err := exp.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "command_injection", Name: "cmdi high", Severity: "high", Summary: "injection works", Evidence: "e", AssetIDs: []int64{assetA}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := exp.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "sqli", Severity: "medium", Summary: "sqli", Evidence: "e", AssetIDs: []int64{assetA}})
	if err != nil {
		t.Fatal(err)
	}
	wrongAsset, err := exp.RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "cmdi", Name: "cmdi elsewhere", Severity: "medium", Summary: "cmdi elsewhere", Evidence: "e", AssetIDs: []int64{assetB}})
	if err != nil {
		t.Fatal(err)
	}

	refuted, err := exp.RefuteFindingsByDeadEnd(901, []int64{assetA}, "api root is a static health responder: 60+ command-injection payload variants returned identical responses")
	if err != nil {
		t.Fatal(err)
	}
	if len(refuted) != 1 || refuted[0] != cmdi.FindingID {
		t.Fatalf("refuted=%v want [%d]", refuted, cmdi.FindingID)
	}
	var vs, note, counter string
	if err := d.QueryRow(`SELECT verification_status, verification_note, COALESCE(counterevidence,'') FROM findings WHERE id=$1`, cmdi.FindingID).Scan(&vs, &note, &counter); err != nil {
		t.Fatal(err)
	}
	if vs != VerificationFalsePositive {
		t.Fatalf("verification_status=%q", vs)
	}
	if !strings.Contains(note, "dead-end fact #901") {
		t.Fatalf("note=%q", note)
	}
	if !strings.Contains(counter, "fact #901") {
		t.Fatalf("counterevidence=%q", counter)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, cmdi.FindingID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("human disposition mutated: %q", status)
	}
	// Unrelated findings (different vuln family, different asset) stay untouched.
	var vsOther string
	if err := d.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, other.FindingID).Scan(&vsOther); err != nil {
		t.Fatal(err)
	}
	if vsOther == VerificationFalsePositive {
		t.Fatal("sqli finding refuted by a command-injection fact")
	}
	if err := d.QueryRow(`SELECT verification_status FROM findings WHERE id=$1`, wrongAsset.FindingID).Scan(&vsOther); err != nil {
		t.Fatal(err)
	}
	if vsOther == VerificationFalsePositive {
		t.Fatal("finding on a different asset refuted")
	}
}
