package report

import (
	"fmt"
	"slices"
	"strings"

	"sudex/db"
)

// findingState is the report's reading of one finding: the triage verdict a human
// recorded, or — while triage is still untouched — the verifier's false-positive
// verdict. The zero value means no status is known at all (no row, or the lookup
// failed), which is never promoted to "confirmed" nor demoted to "excluded".
type findingState string

// reportStates is the fixed order in which states are counted and worded. A state
// the report does not know yet is still counted, under its own name.
var reportStates = []struct {
	key   findingState
	label string
}{
	{db.FindingConfirmed, "confirmed"},
	{db.FindingInProgress, "being fixed"},
	{db.FindingResolved, "resolved"},
	{db.FindingFixed, "fixed"},
	{db.FindingRiskAccepted, "risk accepted"},
	{db.FindingPending, "not yet confirmed"},
	{"", "status unknown"},
	{db.FindingFalsePositive, "false positive"},
	{db.FindingDuplicate, "duplicate"},
	{db.FindingIgnored, "ignored"},
}

func (q Quality) state() findingState {
	if q.Missing || q.Unavailable {
		return ""
	}
	status := nz(q.Status, db.FindingPending)
	if status == db.FindingPending && q.Verification == db.VerificationFalsePositive {
		return db.FindingFalsePositive
	}
	return findingState(status)
}

// excluded reports whether triage ruled the finding out. Such findings are counted
// but never written up: a deliverable must not present a false positive as a
// vulnerability.
func (s findingState) excluded() bool {
	switch s {
	case db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored:
		return true
	}
	return false
}

func (s findingState) label() string {
	for _, r := range reportStates {
		if r.key == s {
			return r.label
		}
	}
	return string(s)
}

// statusBreakdown renders "2 confirmed, 1 not yet confirmed" for the states that
// occur, in reportStates order, with unknown states after them.
func statusBreakdown(states []findingState) string {
	counts := map[findingState]int{}
	var order []findingState
	for _, r := range reportStates {
		order = append(order, r.key)
	}
	for _, s := range states {
		if !slices.Contains(order, s) {
			order = append(order, s)
		}
		counts[s]++
	}
	var parts []string
	for _, s := range order {
		if n := counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s.label()))
		}
	}
	return strings.Join(parts, ", ")
}
