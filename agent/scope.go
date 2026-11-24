package agent

import (
	"strings"

	"sudex/db"
)

// maxScopeLines bounds each list of the scope block.
const maxScopeLines = 100

// scopeBlock renders the authorised scope of a task (its allow rules) and what is always
// blocked, for the system prompt. The target gate enforces both whatever the agent does;
// the block exists so that an agent does not plan work that will only be held. Empty when
// the task has no rules. A read error renders nothing: enforcement does not depend on it.
func scopeBlock(as *db.AssetStore, taskID int64) string {
	if as == nil || taskID <= 0 {
		return ""
	}
	block, allow, err := as.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return ""
	}
	in, out := scopeLines(allow), scopeLines(block)
	if len(in) == 0 && len(out) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Authorised scope (set by the operator and enforced by the platform)]:")
	if len(in) > 0 {
		b.WriteString("\nIn scope:\n" + strings.Join(in, "\n"))
		b.WriteString("\n(*.example.com means the hosts below example.com, not example.com itself. An address is in scope only when it is listed, not because a name in scope points to it.)")
		b.WriteString("\nA call that names any other host is held until the operator approves it, and may never be. Do the work inside the scope first; name an outside host only when the goal cannot be met without it, never out of curiosity, and do not test it.")
	}
	if len(out) > 0 {
		b.WriteString("\nNever contact:\n" + strings.Join(out, "\n"))
	}
	return b.String()
}

func scopeLines(rules []db.AssetInterceptRule) []string {
	var out []string
	for _, r := range rules {
		if line := r.ScopeLine(); r.Enabled && line != "" {
			if len(out) == maxScopeLines {
				return append(out, "- (more not listed)")
			}
			out = append(out, "- "+line)
		}
	}
	return out
}
