package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestVulnClassOf(t *testing.T) {
	for _, c := range []struct{ class, name, want string }{
		{"CWE-89", "", "sqli"}, {"SQL Injection", "", "sqli"}, {"sqli", "", "sqli"}, {"", "Error-based SQL injection in search", "sqli"},
		{"NoSQL injection", "", "nosqli"}, {"cwe-79", "", "xss"}, {"Reflected Cross-Site Scripting", "", "xss"},
		{"IDOR", "", "idor"}, {"BOLA", "", "idor"}, {"CWE-639", "", "idor"}, {"cwe-7890", "", "cwe-7890"},
		{"Information Disclosure", "", "infoleak"}, {"My_custom class", "", "my-custom-class"}, {"", "", ""},
	} {
		if got := vulnClassOf(c.class, c.name); got != c.want {
			t.Errorf("%q %q = %q, want %q", c.class, c.name, got, c.want)
		}
	}
}

func TestSimilarFindings(t *testing.T) {
	mk := func(class, name, summary, evidence string, assets ...int64) similarityInput {
		return newSimilarityInput(1, class, name, summary, evidence, "app.test", assets)
	}
	for _, c := range []struct {
		what string
		a, b similarityInput
		want bool
	}{
		{"same class, endpoint and parameter, other wording",
			mk("CWE-89", "SQL injection in search", "boolean based", "GET https://app.test/search?q=1' HTTP/1.1"),
			mk("sqli", "Error-based SQLi on the product search", "db error", "curl 'http://app.test/search?q=%27'"), true},
		{"ids in the path are one endpoint",
			mk("IDOR", "Order IDOR", "", "https://app.test/api/orders/17"),
			mk("BOLA", "Read other users' orders", "", "https://app.test/api/orders/9912"), true},
		{"request line plus the asset's host",
			mk("xss", "XSS", "", "POST /comment?text=x HTTP/1.1"),
			mk("xss", "Stored XSS", "", "https://app.test/comment?text=y"), true},
		{"other parameter", mk("sqli", "SQLi", "", "https://app.test/search?q=1"), mk("sqli", "SQLi", "", "https://app.test/search?sort=1"), false},
		{"prose names other parameters", mk("sqli", "SQLi in parameter `id`", "", "https://app.test/item"), mk("sqli", "SQLi in parameter `name`", "", "https://app.test/item"), false},
		{"other class", mk("sqli", "SQLi", "", "https://app.test/search?q=1"), mk("xss", "XSS", "", "https://app.test/search?q=1"), false},
		{"other path", mk("sqli", "SQLi", "", "https://app.test/search?q=1"), mk("sqli", "SQLi", "", "https://app.test/login?q=1"), false},
		{"other host", mk("sqli", "SQLi", "", "https://app.test/search?q=1"), mk("sqli", "SQLi", "", "https://api.test/search?q=1"), false},
		{"site root with unlike titles", mk("infoleak", "Server version header", "", "https://app.test/"), mk("infoleak", "Exposed git repository", "", "https://app.test/"), false},
		{"shared asset and title, no endpoint", mk("default creds", "Default admin password on Redis", "", "", 7), mk("weak password", "Default admin password on Redis", "", "", 7), true},
		{"shared asset, other title", mk("infoleak", "Backup file exposed", "", "", 7), mk("infoleak", "Debug endpoint enabled", "", "", 7), false},
		{"nothing in common but the class", mk("infoleak", "Backup file exposed", "", ""), mk("infoleak", "Backup file exposed", "", ""), false},
		{"no class", mk("", "", "", "https://app.test/a"), mk("", "", "", "https://app.test/a"), false},
	} {
		if why, got := similarFindings(c.a, c.b); got != c.want {
			t.Errorf("%s: %v (%s)", c.what, got, why)
		}
		if _, got := similarFindings(c.b, c.a); got != c.want {
			t.Errorf("%s, reversed: %v", c.what, got)
		}
	}
}

// The text of a finding is written by an agent that reads hostile pages.
func TestSimilarityBounded(t *testing.T) {
	hostile := []string{
		strings.Repeat("https://a.test/", 20000), strings.Repeat("GET /", 20000), strings.Repeat("parameter ", 20000), strings.Repeat("%", 50000),
		"https://[::1", "https://a.test/%zz?%zz=1", strings.Repeat("\x00", 1000),
	}
	// What one recording may cost: a full set of candidates, each as large as it gets.
	for _, text := range hostile {
		start := time.Now()
		for range maxSimilarCandidates {
			in := newSimilarityInput(1, text, text, text, text, "h", nil)
			similarFindings(in, in)
		}
		if d := time.Since(start); d > 10*time.Second { // well under a second without the race detector
			t.Fatalf("%.20q: %d comparisons took %v", text, maxSimilarCandidates, d)
		}
	}
}

func TestRecordFindingWarnsAboutADuplicate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	host := fmt.Sprintf("dup%d.test", time.Now().UnixNano())
	newTask := func() *Task {
		task, err := d.CreateTaskWithOptions("similar", "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
		return task
	}
	one, two := newTask(), newTask()
	record := func(task *Task, class, name, evidence string) *RecordedFinding {
		t.Helper()
		out, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{TaskID: task.ID, VulnClass: class, Name: name, Severity: "high", Summary: name, Evidence: evidence, Worker: "w",
			EvidenceOrigin: EvidenceOriginRecorded, EvidenceActivityID: 5})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := record(one, "sqli", "SQL injection in search", "https://"+host+"/search?q=1")
	if first.SimilarTo != 0 {
		t.Fatalf("the first finding is like %d", first.SimilarTo)
	}
	if other := record(one, "sqli", "SQL injection in sort", "https://"+host+"/search?sort=1"); other.SimilarTo != 0 {
		t.Fatalf("another parameter is like %d", other.SimilarTo)
	}
	again := record(one, "CWE-89", "Boolean SQLi", "GET https://"+host+"/search?q=2")
	third := record(two, "SQL injection", "SQLi", "https://"+host+"/search?q=3") // another task
	for name, got := range map[string]*RecordedFinding{"same task": again, "other task": third} {
		if got.SimilarTo != first.FindingID || !strings.Contains(got.SimilarReason, host+"/search") {
			t.Fatalf("%s: like %d (%s), want the original %d", name, got.SimilarTo, got.SimilarReason, first.FindingID)
		}
	}
	f, err := d.GetFinding(again.FindingID)
	if err != nil || f.SimilarTo != first.FindingID || f.Status != FindingPending || f.Proof() != ProofOutput {
		t.Fatalf("%+v %v", f, err)
	}
	if n, err := d.DismissFindingSimilarity(again.FindingID); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if f, _ = d.GetFinding(again.FindingID); f.SimilarTo != 0 {
		t.Fatal("a likeness that was ruled out is still shown")
	}
}
