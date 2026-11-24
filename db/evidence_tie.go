package db

import (
	"strings"
)

// Evidence counts as observed only when it quotes the output of a tool. Everything
// else in the recorded activity is written by the agent or by the platform: the call
// that makes the claim carries the claim's own text, and the replies of the platform's
// record tools repeat what agents stored earlier.

// echoTools are the tools whose results repeat platform records, agent statements or
// a finding's own evidence. Their output never ties a claim to an observation.
var echoTools = []string{
	"graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest",
	"get_worker_output", "get_worker_trace", "search_all_worker_traces",
	"add_hint", "add_intent", "steer_work", "kill_work",
	"set_goals", "set_constraints", "list_goals", "prove_goal", "goal_met",
	"insert_assets", "add_company_scope", "add_task_scope", "list_assets",
	"list_untested_assets", "list_companies", "report_finding", "record_fact",
	"save_task_credential", "list_task_credentials", "record_coverage",
	"list_tasks", "list_llm_profiles", "spawn_task", "pause_task", "get_task_graph",
	"list_task_findings", "add_task_hint", "get_task_worker_trace",
	"list_task_worker_traces", "search_task_worker_traces", "get_task_node_detail",
	"update_finding_report", "get_finding_traffic", "bind_finding_traffic",
	"get_finding_retest_context", "record_finding_retest_result",
	"create_skill", "update_skill_file", "ask_operator", "TodoWrite", "Write", "Edit", "MultiEdit",
	"Skill", "skill",
}

// platformBlockPrefix opens every message the platform answers a call with instead of
// running it (guard.systemBlockMessage and its siblings).
const platformBlockPrefix = "[sudex platform control"

// observedActivity is the condition an activity row must meet to count as an
// observation. $tools is the placeholder of echoTools, $block of platformBlockPrefix.
func observedActivity(tools, block string) string {
	return `kind='tool_result' AND COALESCE(tool,'') <> ALL(` + tools + `::text[])
  AND NOT starts_with(COALESCE(detail,''), ` + block + `) AND NOT starts_with(COALESCE(summary,''), ` + block + `)`
}

const (
	evidenceMinRunes = 12 // a shorter fragment ("200 OK") ties to anything
	evidenceMaxLines = 20
)

// EvidenceLines splits evidence text into the substantive lines that can be looked for
// verbatim. Markdown decoration around a quoted line is dropped.
func EvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for _, raw := range strings.Split(evidence, "\n") {
		line := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(raw), ">"))
		line = strings.TrimSpace(strings.Trim(line, "`"))
		if len([]rune(line)) < evidenceMinRunes || seen[line] {
			continue
		}
		seen[line] = true
		if out = append(out, line); len(out) == evidenceMaxLines {
			break
		}
	}
	return out
}

// conversationObserved reports whether a tool result of the conversation carries one
// of the lines verbatim.
func conversationObserved(q queryRower, conversationID int64, lines []string) (ok bool, err error) {
	if len(lines) == 0 {
		return false, nil
	}
	err = q.QueryRow(`SELECT EXISTS(SELECT 1 FROM conversation_activities a WHERE conversation_id=$1 AND `+observedActivity("$3", "$4")+`
  AND EXISTS (SELECT 1 FROM unnest($2::text[]) AS line WHERE strpos(COALESCE(a.detail,''), line) > 0))`,
		conversationID, lines, echoTools, platformBlockPrefix).Scan(&ok)
	return ok, err
}
