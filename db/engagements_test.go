package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func cleanupEngagement(d *DB, id int64) {
	d.Exec(`DELETE FROM engagements WHERE id = $1`, id)
}

func TestEngagementCreateGetListUpdateCompaniesDeleteAssign(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	es := d.Engagements()
	cs := d.Companies()
	stamp := time.Now().UnixNano()

	c1, _, err := cs.UpsertCompany(fmt.Sprintf("Eng Co A %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, c1)
	c2, _, err := cs.UpsertCompany(fmt.Sprintf("Eng Co B %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, c2)

	starts := "2026-01-01"
	ends := "2026-03-31"
	e, err := es.CreateEngagement(
		fmt.Sprintf("Acme Q1 %d", stamp),
		"desc",
		"",
		"acme_researcher",
		&starts,
		&ends,
		[]int64{c1, c1, c2},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupEngagement(d, e.ID)
	if e.Status != "active" {
		t.Fatalf("default status=%q want active", e.Status)
	}
	if e.CompanyIDs == nil || len(e.CompanyIDs) != 2 || e.CompanyIDs[0] != c1 || e.CompanyIDs[1] != c2 {
		t.Fatalf("company_ids=%v want [%d %d]", e.CompanyIDs, c1, c2)
	}
	if e.StartsOn == nil || *e.StartsOn != starts || e.EndsOn == nil || *e.EndsOn != ends {
		t.Fatalf("dates starts=%v ends=%v", e.StartsOn, e.EndsOn)
	}
	if e.HackerOneUsername != "acme_researcher" {
		t.Fatalf("hackerone_username=%q want acme_researcher", e.HackerOneUsername)
	}

	got, err := es.GetEngagement(e.ID)
	if err != nil || got == nil {
		t.Fatalf("GetEngagement: %v %#v", err, got)
	}
	if got.Name != e.Name || len(got.CompanyIDs) != 2 {
		t.Fatalf("get mismatch: %+v", got)
	}

	task1, err := d.CreateTask(fmt.Sprintf("eng task1 %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task1.ID) }()
	task2, err := d.CreateTask(fmt.Sprintf("eng task2 %d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task2.ID) }()
	if _, err := es.AssignTasks(e.ID, []int64{task1.ID, task2.ID}); err != nil {
		t.Fatal(err)
	}

	list, err := es.ListEngagements()
	if err != nil {
		t.Fatal(err)
	}
	var summary *EngagementSummary
	for _, item := range list {
		if item.ID == e.ID {
			summary = item
			break
		}
	}
	if summary == nil {
		t.Fatal("created engagement missing from list")
	}
	if summary.TaskCount != 2 || summary.CompanyCount != 2 {
		t.Fatalf("counts task=%d company=%d want 2/2", summary.TaskCount, summary.CompanyCount)
	}
	if summary.CompanyIDs == nil {
		t.Fatal("list company_ids is nil")
	}

	updated, err := es.UpdateEngagement(e.ID, "Renamed", "new desc", "archived", "acme_researcher", &starts, &ends)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Renamed" || updated.Status != "archived" || updated.Description != "new desc" || updated.HackerOneUsername != "acme_researcher" {
		t.Fatalf("update fields: %+v", updated)
	}
	if len(updated.CompanyIDs) != 2 {
		t.Fatalf("update touched companies: %v", updated.CompanyIDs)
	}

	replaced, err := es.SetEngagementCompanies(e.ID, []int64{c2})
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced.CompanyIDs) != 1 || replaced.CompanyIDs[0] != c2 {
		t.Fatalf("set companies=%v want [%d]", replaced.CompanyIDs, c2)
	}

	eB, err := es.CreateEngagement(fmt.Sprintf("Move Target %d", stamp), "", "active", "", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupEngagement(d, eB.ID)
	if _, err := es.AssignTasks(eB.ID, []int64{task1.ID}); err != nil {
		t.Fatal(err)
	}
	engID, err := es.EngagementIDForTask(task1.ID)
	if err != nil || engID == nil || *engID != eB.ID {
		t.Fatalf("move eng=%v err=%v want %d", engID, err, eB.ID)
	}
	forTask, err := es.EngagementForTask(task1.ID)
	if err != nil || forTask == nil || forTask.ID != eB.ID {
		t.Fatalf("EngagementForTask=%+v err=%v want engagement %d", forTask, err, eB.ID)
	}
	if _, err := es.AssignTasks(0, []int64{task1.ID}); err != nil {
		t.Fatal(err)
	}
	engID, err = es.EngagementIDForTask(task1.ID)
	if err != nil || engID != nil {
		t.Fatalf("unassign eng=%v err=%v", engID, err)
	}

	if _, err := es.AssignTasks(e.ID, []int64{task2.ID}); err != nil {
		t.Fatal(err)
	}
	if err := es.DeleteEngagement(e.ID); err != nil {
		t.Fatal(err)
	}
	gone, err := es.GetEngagement(e.ID)
	if err != nil || gone != nil {
		t.Fatalf("deleted get=%v err=%v", gone, err)
	}
	engID, err = es.EngagementIDForTask(task2.ID)
	if err != nil || engID != nil {
		t.Fatalf("delete should detach task2 eng=%v err=%v", engID, err)
	}
	if c, err := cs.GetCompany(c1); err != nil || c == nil {
		t.Fatalf("company deleted by engagement delete: %v", err)
	}
	if c, err := cs.GetCompany(c2); err != nil || c == nil {
		t.Fatalf("company deleted by engagement delete: %v", err)
	}
}

func TestEngagementValidationAndMissing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	es := d.Engagements()

	if _, err := es.CreateEngagement("  ", "", "active", "", nil, nil, nil); !errors.Is(err, ErrEngagementInvalid) {
		t.Fatalf("empty name err=%v", err)
	}
	if _, err := es.CreateEngagement("x", "", "nope", "", nil, nil, nil); !errors.Is(err, ErrEngagementInvalid) {
		t.Fatalf("bad status err=%v", err)
	}
	starts := "2026-03-01"
	ends := "2026-01-01"
	if _, err := es.CreateEngagement("x", "", "active", "", &starts, &ends, nil); !errors.Is(err, ErrEngagementInvalid) {
		t.Fatalf("ends<starts err=%v", err)
	}
	if _, err := es.CreateEngagement("x", "", "active", "bad name!", nil, nil, nil); !errors.Is(err, ErrEngagementInvalid) {
		t.Fatalf("bad hackerone username err=%v", err)
	}
	if _, err := es.CreateEngagement("x", "", "active", "", nil, nil, []int64{999999999}); !errors.Is(err, ErrEngagementInvalid) {
		t.Fatalf("bogus company err=%v", err)
	}
	if _, err := es.UpdateEngagement(999999999, "x", "", "active", "", nil, nil); !errors.Is(err, ErrEngagementNotFound) {
		t.Fatalf("update missing err=%v", err)
	}
	if _, err := es.SetEngagementCompanies(999999999, nil); !errors.Is(err, ErrEngagementNotFound) {
		t.Fatalf("set companies missing err=%v", err)
	}
	if err := es.DeleteEngagement(999999999); !errors.Is(err, ErrEngagementNotFound) {
		t.Fatalf("delete missing err=%v", err)
	}
	if _, err := es.AssignTasks(999999999, []int64{1}); !errors.Is(err, ErrEngagementNotFound) {
		t.Fatalf("assign missing engagement err=%v", err)
	}
}
