package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// What stands behind a finding. The server derives it from what it recorded itself;
// no declaration of an agent enters it.
const (
	ProofTraffic = "traffic" // captured traffic is bound as proof or verification
	ProofRetest  = "retest"  // a retest reproduced it and quoted its own output
	ProofOutput  = "output"  // the evidence quotes recorded tool output of its intent
	ProofNone    = "none"    // nothing recorded supports it
)

// Values of findings.evidence_origin.
const (
	EvidenceOriginRecorded   = "recorded_activity"
	EvidenceOriginUnverified = "unverified"
)

// FindingProof derives the proof of a finding, the strongest first.
func FindingProof(proofTraffic int, reproduced bool, evidenceOrigin string) string {
	switch {
	case proofTraffic > 0:
		return ProofTraffic
	case reproduced:
		return ProofRetest
	case evidenceOrigin == EvidenceOriginRecorded:
		return ProofOutput
	}
	return ProofNone
}

// findingProofCols selects the proof fields of the findings row aliased t, in the
// order findingProofDest scans them.
func findingProofCols(t string) string {
	return `COALESCE(` + t + `.evidence_origin,''),
 (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=` + t + `.id AND b.role IN ('proof','verification')),
 EXISTS(SELECT 1 FROM finding_retests r WHERE r.finding_id=` + t + `.id AND r.status='completed' AND r.verdict='reproduced' AND r.evidence_tied),
 COALESCE((SELECT r.verdict FROM finding_retests r WHERE r.finding_id=` + t + `.id AND r.status='completed' ORDER BY r.id DESC LIMIT 1),''),
 CASE WHEN ` + t + `.similar_dismissed THEN 0 ELSE COALESCE(` + t + `.similar_to,0) END, COALESCE(` + t + `.similar_reason,'')`
}

// FindingProofFields are the columns the proof and the duplicate warning derive from.
type FindingProofFields struct {
	EvidenceOrigin    string // recorded_activity / unverified; "" on findings older than the check
	ProofTrafficCount int    // bindings with the role proof or verification
	Reproduced        bool   // a completed retest reproduced it with tied evidence
	CheckVerdict      string // verdict of the latest completed retest
	SimilarTo         int64  // earlier finding this one looks like; 0 = none, or ruled out
	SimilarReason     string
}

// Proof derives what stands behind the finding.
func (p FindingProofFields) Proof() string {
	return FindingProof(p.ProofTrafficCount, p.Reproduced, p.EvidenceOrigin)
}

func (p *FindingProofFields) dest() []any {
	return []any{&p.EvidenceOrigin, &p.ProofTrafficCount, &p.Reproduced, &p.CheckVerdict, &p.SimilarTo, &p.SimilarReason}
}

// findingDest lists the scan targets of findingSelectCols.
func findingDest(f *DBFinding, assetIDs *string) []any {
	return append([]any{&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, assetIDs, &f.Status, &f.ReportState, &f.CreatedAt, &f.TaskDescription,
		&f.EvidenceVersion, &f.ReportEvidenceVersion, &f.PoELevel, &f.VerificationStatus, &f.VerificationNote,
		&f.Counterevidence, &f.ConfidenceRationale, &f.TrafficCount}, f.FindingProofFields.dest()...)
}

// UnprovenFindings returns those of ids that nothing recorded supports. Unknown ids
// are not among them.
func (d *DB) UnprovenFindings(ctx context.Context, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	raw, _ := json.Marshal(ids)
	rows, err := d.QueryContext(ctx, `SELECT f.id, `+findingProofCols("f")+` FROM findings f
	WHERE f.id IN (SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb)) ORDER BY f.id`, string(raw))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		var p FindingProofFields
		if err := rows.Scan(append([]any{&id}, p.dest()...)...); err != nil {
			return nil, err
		}
		if p.Proof() == ProofNone {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// DismissFindingSimilarity records that an operator ruled the likeness out.
func (d *DB) DismissFindingSimilarity(id int64) (int64, error) {
	res, err := d.Exec(`UPDATE findings SET similar_dismissed=true WHERE id=$1`, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

var errUnprovenVerdict = errors.New("the evidence must quote, word for word, at least one line of output from a check run in this session " +
	"(12 characters or more); a summary, the original evidence or a listing of records does not count. " +
	"Run the check and quote what came back, or save the verdict inconclusive")

func verdictError(verdict, origin string) error {
	if origin == RetestSecondCheck {
		return fmt.Errorf("verdict must be reproduced / not_reproduced / inconclusive in a second check, got %q", verdict)
	}
	return fmt.Errorf("verdict must be reproduced / fixed / inconclusive, got %q", verdict)
}
