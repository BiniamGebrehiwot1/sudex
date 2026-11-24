package db

import (
	"context"
	"testing"
	"time"
)

func TestNextSecondCheck(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("second check", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
	since := time.Now().UTC().Add(-time.Hour)
	// Other tests share the database: only findings of this task may count.
	if _, err := d.Exec(`UPDATE findings SET created_at=now()-interval '2 hours' WHERE task_id IS DISTINCT FROM $1`, task.ID); err != nil {
		t.Fatal(err)
	}
	add := func(severity, age string) int64 {
		t.Helper()
		id, err := d.AddFinding(task.ID, 0, "c", "n", severity, "s", "e", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET created_at=now()-$2::interval WHERE id=$1`, id, age); err != nil {
			t.Fatal(err)
		}
		return id
	}
	serious := []string{SeverityCritical, SeverityHigh}
	next := func() int64 {
		t.Helper()
		id, err := d.NextSecondCheck(ctx, serious, since, 3*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	add(SeverityMedium, "10 minutes")
	add(SeverityCritical, "2 hours") // before it was turned on
	add(SeverityCritical, "1 minute")
	if id := next(); id != 0 {
		t.Fatalf("nothing is due, got #%d", id)
	}
	high, critical := add(SeverityHigh, "20 minutes"), add(SeverityCritical, "10 minutes")
	if id := next(); id != critical {
		t.Fatalf("next = #%d, want the critical #%d", id, critical)
	}
	for name, sql := range map[string][2]string{
		"paused task":      {`UPDATE tasks SET paused=true WHERE id=(SELECT task_id FROM findings WHERE id=$1)`, `UPDATE tasks SET paused=false WHERE id=(SELECT task_id FROM findings WHERE id=$1)`},
		"triaged":          {`UPDATE findings SET status='confirmed' WHERE id=$1`, `UPDATE findings SET status='pending' WHERE id=$1`},
		"likely duplicate": {`UPDATE findings SET similar_to=1 WHERE id=$1`, `UPDATE findings SET similar_dismissed=true WHERE id=$1`},
		"ruled out":        {`UPDATE findings SET verification_status='false_positive' WHERE id=$1`, `UPDATE findings SET verification_status='unverified' WHERE id=$1`},
	} {
		if _, err := d.Exec(sql[0], critical); err != nil {
			t.Fatal(err)
		}
		if id := next(); id == critical {
			t.Errorf("%s: still due", name)
		}
		if _, err := d.Exec(sql[1], critical); err != nil {
			t.Fatal(err)
		}
		if id := next(); id != critical {
			t.Errorf("%s undone: next = #%d, want #%d", name, id, critical)
		}
	}
	before, err := d.SecondCheckUsage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, c, _, err := d.CreateFindingSecondCheck(ctx, critical)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	if u, err := d.SecondCheckUsage(ctx); err != nil || u.Running != before.Running+1 || u.Today != before.Today+1 {
		t.Fatalf("usage %+v -> %+v, %v", before, u, err)
	}
	if id := next(); id != high {
		t.Fatalf("next = #%d, want #%d", id, high)
	}
	// One attempt: a check that failed or was stopped is not started again by itself.
	if err := d.FinishFindingRetest(r.ID, "stopped", "x"); err != nil {
		t.Fatal(err)
	}
	if id := next(); id != high {
		t.Fatalf("a stopped check is due again: #%d", id)
	}
}
