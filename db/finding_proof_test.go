package db

import (
	"context"
	"strings"
	"testing"
)

func TestFindingProofOrder(t *testing.T) {
	for _, c := range []struct {
		traffic    int
		reproduced bool
		origin     string
		want       string
	}{
		{1, true, EvidenceOriginRecorded, ProofTraffic},
		{0, true, EvidenceOriginRecorded, ProofRetest},
		{0, false, EvidenceOriginRecorded, ProofOutput},
		{0, false, EvidenceOriginUnverified, ProofNone},
		{0, false, "", ProofNone}, // older than the check: nothing is claimed for it
	} {
		if got := FindingProof(c.traffic, c.reproduced, c.origin); got != c.want {
			t.Errorf("%+v = %s", c, got)
		}
	}
}

func TestEvidenceLines(t *testing.T) {
	got := EvidenceLines("short\n> `uid=0(root) gid=0(root)`\n```\n  Server: nginx/1.25.3  \nServer: nginx/1.25.3\n```\n" + strings.Repeat("a line that is long enough\n", 3))
	want := []string{"uid=0(root) gid=0(root)", "Server: nginx/1.25.3", "a line that is long enough"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	var many strings.Builder
	for i := range 50 {
		many.WriteString(strings.Repeat("x", 12+i) + "\n")
	}
	if n := len(EvidenceLines(many.String())); n != evidenceMaxLines {
		t.Fatalf("%d lines", n)
	}
}

// Second check: the verdicts it may give, what each does, and that a manual retest
// keeps its own set.
func TestSecondCheckVerdicts(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, from, verdict string) (*DB, int64, error) {
		t.Helper()
		d, fid := retestDB(t)
		if err := d.SetFindingVerification(fid, from, 3, "before"); err != nil {
			t.Fatal(err)
		}
		r, c, created, err := d.CreateFindingSecondCheck(ctx, fid)
		if err != nil || !created || r.Origin != RetestSecondCheck || !strings.HasPrefix(c.Title, "Second check") || !strings.Contains(r.InitialMessage(), "benign explanation") {
			t.Fatalf("create: %+v %+v %v", r, c, err)
		}
		if ok, err := d.StartFindingRetest(ctx, r.ID); !ok || err != nil {
			t.Fatal(ok, err)
		}
		observe(t, d, c.ID)
		err = d.RecordFindingRetestResult(ctx, c.ID, verdict, "summary", observed)
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		return d, fid, err
	}
	for _, c := range []struct{ from, verdict, want, proof string }{
		{VerificationUnverified, "reproduced", VerificationVerified, ProofRetest},
		{VerificationVerified, "reproduced", VerificationVerified, ProofRetest},
		{VerificationVerified, "not_reproduced", VerificationUnverified, ProofNone},
		{VerificationBlocked, "not_reproduced", VerificationUnverified, ProofNone},
		{VerificationVerified, "inconclusive", VerificationVerified, ProofNone},
		{VerificationFalsePositive, "not_reproduced", VerificationFalsePositive, ProofNone},
	} {
		t.Run(c.from+"/"+c.verdict, func(t *testing.T) {
			d, fid, err := run(t, c.from, c.verdict)
			if err != nil {
				t.Fatal(err)
			}
			f, err := d.GetFinding(fid)
			if err != nil || f.VerificationStatus != c.want || f.Proof() != c.proof || f.CheckVerdict != c.verdict {
				t.Fatalf("status=%s proof=%s check=%s err=%v", f.VerificationStatus, f.Proof(), f.CheckVerdict, err)
			}
			if f.Status != FindingPending {
				t.Fatalf("a second check changed the triage status to %s", f.Status)
			}
			rows, err := d.ListFindingRetests(fid)
			if err != nil || len(rows) != 1 || !rows[0].EvidenceTied || rows[0].Origin != RetestSecondCheck {
				t.Fatalf("%+v %v", rows, err)
			}
		})
	}
	t.Run("fixed is not a verdict of a second check", func(t *testing.T) {
		d, fid, err := run(t, VerificationUnverified, "fixed")
		if err == nil || !strings.Contains(err.Error(), "not_reproduced") {
			t.Fatal(err)
		}
		if f, _ := d.GetFinding(fid); f.Status != FindingPending {
			t.Fatal(f.Status)
		}
	})
	t.Run("not_reproduced is not a verdict of a manual retest", func(t *testing.T) {
		d, fid := retestDB(t)
		r, c, _, err := d.CreateFindingRetest(ctx, fid, "")
		if err != nil || r.Origin != RetestManual {
			t.Fatal(r, err)
		}
		_, _ = d.StartFindingRetest(ctx, r.ID)
		observe(t, d, c.ID)
		if err := d.RecordFindingRetestResult(ctx, c.ID, "not_reproduced", "s", observed); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestUnprovenFindings(t *testing.T) {
	d, fid := retestDB(t)
	got, err := d.UnprovenFindings(context.Background(), []int64{fid, 999999999})
	if err != nil || len(got) != 1 || got[0] != fid {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := d.Exec(`UPDATE findings SET evidence_origin=$2 WHERE id=$1`, fid, EvidenceOriginRecorded); err != nil {
		t.Fatal(err)
	}
	if got, err := d.UnprovenFindings(context.Background(), []int64{fid}); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := d.UnprovenFindings(context.Background(), nil); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
