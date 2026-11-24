package agent

import (
	"fmt"
	"strings"
	"testing"

	"sudex/db"
)

func TestScopeBlock(t *testing.T) {
	if scopeBlock(nil, 1) != "" {
		t.Fatal("no store")
	}
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("scope block", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	if got := scopeBlock(as, task.ID); got != "" {
		t.Fatalf("without rules: %q", got)
	}
	add := func(action, kind, pattern string, on bool) {
		t.Helper()
		if _, err := as.CreateTaskInterceptRule(task.ID, action, kind, pattern, "", on); err != nil {
			t.Fatal(err)
		}
	}
	add("allow", "fuzzy_domain", ".example.com", true)
	add("allow", "cidr", "203.0.113.0/24", true)
	add("allow", "exact_domain", "disabled.example.org", false)
	add("block", "exact_domain", "billing.example.com", true)
	got := scopeBlock(as, task.ID)
	in, out, found := strings.Cut(got, "Never contact:")
	if !found || !strings.Contains(in, "- *.example.com\n") || !strings.Contains(in, "- 203.0.113.0/24") || !strings.Contains(out, "- billing.example.com") || strings.Contains(got, "disabled") {
		t.Fatalf("%q", got)
	}
	for i := range maxScopeLines + 10 {
		add("allow", "exact_domain", fmt.Sprintf("h%d.example.net", i), true)
	}
	if got := scopeBlock(as, task.ID); strings.Count(got, "\n- ") > maxScopeLines+3 || !strings.Contains(got, "more not listed") {
		t.Fatalf("%d lines", strings.Count(got, "\n- "))
	}
}
