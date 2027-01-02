package db

import (
	"context"
	"testing"
	"time"
)

func TestFailedAngleLessonsAndPrecisionTelemetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	task, err := d.CreateTask("precision", "test precision", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Assets().AddFailedAngle(task.ID, "worker", "api.example.test", "sqli on /login", "WAF blocked 403"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	var lessonID int64
	if err := d.QueryRow(`SELECT l.id FROM rsi_lessons l
		JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
		WHERE e.source_kind='failed_angle' AND l.kind='negative' ORDER BY l.id DESC LIMIT 1`).Scan(&lessonID); err != nil {
		t.Fatalf("failed_angle lesson missing: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, lessonID)
	})
	// Add several confirmed/verified sqli findings + failed angles => precision multiplier bounded.
	var fid int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status)
		VALUES($1,'sqli','SQLi','sqli on search','high','confirmed','verified') RETURNING id`, task.ID).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })
	v, total, mult := d.TechniquePrecision(ctx, "sqli")
	if v < 1 || total < 1 || mult < 0.7 || mult > 1.3 {
		t.Fatalf("precision v=%d total=%d mult=%f", v, total, mult)
	}
	if mult <= 1.0 {
		t.Fatalf("verified technique should bias above 1.0, got %f", mult)
	}
	// Negative lesson contradicted by verified finding retires.
	// The failed-angle lesson cue is derived from technique "sqli".
	_, retired, err := d.UpdateLessonLifecycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var status string
	_ = d.QueryRow(`SELECT status FROM rsi_lessons WHERE id=$1`, lessonID).Scan(&status)
	if status != "retired" && retired == 0 {
		t.Fatalf("expected recovery/retire count>0 or retired status, status=%s retired=%d", status, retired)
	}
}

func TestUpdateLessonLifecyclePromotesRecurringCandidate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	key := "test-lifecycle-promote-" + timeNowString()
	var id int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status)
		VALUES($1,'positive','general','do the thing','candidate') RETURNING id`, key).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, id) })
	for i := int64(1); i <= 2; i++ {
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,'test',$2,'e')`, id, i+1000000); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := d.UpdateLessonLifecycle(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM rsi_lessons WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "adopted" {
		t.Fatalf("status=%s want adopted", status)
	}
}

func timeNowString() string {
	return time.Now().Format("20060102150405.000000000")
}
