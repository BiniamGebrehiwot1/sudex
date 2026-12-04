package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Cross-instance task-archive import.
//
// Restore (task_archives_restore.go) is same-instance: it asserts the package's
// task/exploration ids match an existing stub and preserves every id. Import is
// the opposite — the package was produced on a DIFFERENT instance, so every
// BIGSERIAL primary key may already be taken here. The importer allocates fresh
// ids for the task, its exploration, and every exploration node up front (so the
// file installer and the database agree), then renumbers the remaining tables
// and rewrites every foreign key and embedded reference before inserting.
//
// Content-addressed data (evidence bodies, traffic) carries no task/exploration
// id in its keys and is installed unchanged. References that cannot be carried
// across instances (a source task for inheritance, a deleted LLM profile /
// company / category) are dropped with a warning, exactly as restore drops them.

// ImportRemap is the set of fresh ids the file installer and the database import
// must agree on. NodeMap is keyed by the OLD exploration-node id.
type ImportRemap struct {
	NewTaskID int64
	NewExpID  int64
	NodeMap   map[int64]int64
}

// ReserveImportTarget allocates the fresh task id, exploration id, and a new id
// for every exploration node in the package. Sequence values are reserved
// (nextval) rather than inserted, so the result is stable regardless of the
// transaction the import later runs in, and the file installer can rename
// id-keyed paths before the database rows exist.
func (d *DB) ReserveImportTarget(snapshot *TaskArchiveSnapshot) (ImportRemap, error) {
	var remap ImportRemap
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return remap, ErrTaskArchiveFormatMismatch
	}
	nodeRows, err := decodeArchiveRows(snapshot.Tables["exploration_nodes"])
	if err != nil {
		return remap, err
	}
	if err := d.QueryRow(`SELECT nextval(pg_get_serial_sequence('tasks','id'))`).Scan(&remap.NewTaskID); err != nil {
		return remap, err
	}
	if err := d.QueryRow(`SELECT nextval(pg_get_serial_sequence('explorations','id'))`).Scan(&remap.NewExpID); err != nil {
		return remap, err
	}
	ids, err := reserveSerialIDs(d.DB, "exploration_nodes", "id", len(nodeRows))
	if err != nil {
		return remap, err
	}
	remap.NodeMap = make(map[int64]int64, len(nodeRows))
	for i, row := range nodeRows {
		old, ok := jsonInt64(row["id"])
		if !ok || old <= 0 {
			return remap, errors.New("archived exploration node has an invalid id")
		}
		remap.NodeMap[old] = ids[i]
	}
	return remap, nil
}

// ImportTaskArchiveCrossInstance recreates the archived task as a brand-new task
// using the ids reserved by ReserveImportTarget. llmRecords is the streamed
// NDJSON reader for format >= 2 (nil otherwise). It returns the per-association
// warnings (dropped inheritance, deleted profiles/companies/categories).
func (d *DB) ImportTaskArchiveCrossInstance(
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
	remap ImportRemap,
) ([]string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, ErrTaskArchiveFormatMismatch
	}
	streamedLLM := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLM != TaskArchiveLLMRecordsPath) {
		return nil, fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLM != "" && llmRecords == nil {
		return nil, fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	if remap.NewTaskID <= 0 || remap.NewExpID <= 0 || remap.NodeMap == nil {
		return nil, errors.New("import target ids were not reserved")
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}

	warnings := []string{}
	newTaskID := remap.NewTaskID
	newExpID := remap.NewExpID
	nodeMap := remap.NodeMap

	// 1. Exploration + task rows with the reserved ids.
	if err := insertImportedExploration(tx, snapshot.Tables["explorations"], newExpID); err != nil {
		return nil, fmt.Errorf("import exploration: %w", err)
	}
	taskWarnings, err := insertImportedTask(tx, snapshot.Tables["tasks"], newTaskID, newExpID, remainingTimeoutSeconds)
	if err != nil {
		return nil, fmt.Errorf("import task: %w", err)
	}
	warnings = append(warnings, taskWarnings...)

	// 2. Assets (natural-key match or fresh id) then asset-id references.
	assetMap, assetWarnings, err := restoreArchiveAssets(tx, newTaskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, fmt.Errorf("import assets: %w", err)
	}
	warnings = append(warnings, assetWarnings...)

	tables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	tables["findings"], err = normalizeArchivedFindingVersions(tables["findings"])
	if err != nil {
		return nil, err
	}

	// 3. Reserve fresh primary keys for the renumbered tables and build the id
	// maps every reference below is rewritten against.
	findingMap, err := renumberTable(tx, tables, "findings", "id")
	if err != nil {
		return nil, err
	}
	activityMap, err := renumberTable(tx, tables, "activity", "id")
	if err != nil {
		return nil, err
	}
	for _, leaf := range []string{"task_constraints", "llm_usage", "skill_usage", "tool_usage"} {
		if _, err := renumberTable(tx, tables, leaf, "id"); err != nil {
			return nil, err
		}
	}

	// 4. Rewrite foreign keys / embedded references to the new ids.
	if err := remapImportedReferences(tables, newTaskID, newExpID, nodeMap, findingMap, activityMap); err != nil {
		return nil, err
	}

	// 5. Insert the graph in foreign-key order.
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
		if err := insertArchiveRows(tx, table, tables[table]); err != nil {
			return nil, fmt.Errorf("import %s: %w", table, err)
		}
	}
	if relWarnings, err := restoreTaskRelations(tx, newTaskID, tables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, relWarnings...)
	}
	if err := insertImportedSideQuestions(tx, tables, newTaskID, newExpID, nodeMap); err != nil {
		return nil, err
	}
	if scopeWarnings, err := restoreTaskScopes(tx, retargetTaskRows(tables["task_scope"], newTaskID)); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, scopeWarnings...)
	}
	if chainWarnings, err := restoreTaskLLMProfiles(tx, retargetTaskRows(tables["task_llm_profiles"], newTaskID)); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, chainWarnings...)
	}
	if err := insertImportedTaskAssetLinks(tx, tables["task_asset_links"], newTaskID); err != nil {
		return nil, fmt.Errorf("import task_asset_links: %w", err)
	}
	if err := insertArchiveRows(tx, "findings", tables["findings"]); err != nil {
		return nil, fmt.Errorf("import findings: %w", err)
	}
	if err := importFindingTrafficTx(tx, snapshot, newTaskID, findingMap); err != nil {
		return nil, fmt.Errorf("import finding traffic: %w", err)
	}

	// 6. LLM records: streamed rows get fresh serial ids (nothing references
	// them); the task id and session id are rewritten per row.
	if streamedLLM != "" {
		count, err := insertImportedLLMRecordsStream(tx, llmRecords, newTaskID, snapshot.ExplorationID, newExpID, nodeMap)
		if err != nil {
			return nil, fmt.Errorf("import llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return nil, fmt.Errorf("import llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertImportedLLMRecordsTable(tx, tables["llm_records"], newTaskID, snapshot.ExplorationID, newExpID, nodeMap); err != nil {
		return nil, fmt.Errorf("import llm_records: %w", err)
	}

	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(tx, table, tables[table]); err != nil {
			return nil, fmt.Errorf("import %s: %w", table, err)
		}
	}
	if err := importInterceptRows(tx, tables["intercept_pending"], newTaskID); err != nil {
		return nil, err
	}

	return warnings, tx.Commit()
}

// reserveSerialIDs reserves n values from a BIGSERIAL column's sequence.
func reserveSerialIDs(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, table, column string, n int) ([]int64, error) {
	if n <= 0 {
		return nil, nil
	}
	rows, err := q.Query(`SELECT nextval(pg_get_serial_sequence($1,$2)) FROM generate_series(1,$3)`, table, column, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0, n)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) != n {
		return nil, fmt.Errorf("reserved %d ids for %s.%s, expected %d", len(ids), table, column, n)
	}
	return ids, nil
}

// renumberTable reserves a fresh primary key for every row of tables[name],
// rewrites the id in place, and returns the old->new map. Rows with no id are an
// error (the archive is corrupt). tables[name] is replaced with the renumbered
// JSON.
func renumberTable(tx *sql.Tx, tables map[string]json.RawMessage, name, idKey string) (map[int64]int64, error) {
	rows, err := decodeArchiveRows(tables[name])
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return map[int64]int64{}, nil
	}
	ids, err := reserveSerialIDs(tx, name, idKey, len(rows))
	if err != nil {
		return nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	for i, row := range rows {
		old, ok := jsonInt64(row[idKey])
		if !ok || old <= 0 {
			return nil, fmt.Errorf("archived %s row has an invalid %s", name, idKey)
		}
		mapping[old] = ids[i]
		row[idKey] = ids[i]
	}
	tables[name], err = json.Marshal(rows)
	return mapping, err
}

// remapImportedReferences rewrites every foreign key and embedded reference in
// the in-memory tables (asset ids are already remapped by the caller). Soft
// references (no SQL FK) are mapped when the target exists and nulled otherwise.
func remapImportedReferences(
	tables map[string]json.RawMessage,
	newTaskID, newExpID int64,
	nodeMap, findingMap, activityMap map[int64]int64,
) error {
	set := func(name string, fn func(row map[string]any)) error {
		rows, err := decodeArchiveRows(tables[name])
		if err != nil {
			return err
		}
		for _, row := range rows {
			fn(row)
		}
		tables[name], err = json.Marshal(rows)
		return err
	}

	if err := set("exploration_nodes", func(row map[string]any) {
		row["exploration_id"] = newExpID
		// The node's own primary key must move to the id reserved for it in
		// ReserveImportTarget; edges, anchors and activity already reference the
		// new nodeMap ids, so leaving the old id here fails the FK on insert.
		remapField(row, "id", nodeMap, false)
	}); err != nil {
		return err
	}
	if err := set("exploration_edges", func(row map[string]any) {
		row["exploration_id"] = newExpID
		remapField(row, "src_id", nodeMap, false)
		remapField(row, "dst_id", nodeMap, false)
	}); err != nil {
		return err
	}
	if err := set("exploration_anchors", func(row map[string]any) {
		remapField(row, "node_id", nodeMap, false)
	}); err != nil {
		return err
	}
	if err := set("task_constraints", func(row map[string]any) {
		row["exploration_id"] = newExpID
	}); err != nil {
		return err
	}
	if err := set("activity", func(row map[string]any) {
		row["exploration_id"] = newExpID
		remapField(row, "node_id", nodeMap, true)
	}); err != nil {
		return err
	}
	if err := set("findings", func(row map[string]any) {
		row["task_id"] = newTaskID
		remapField(row, "node_id", nodeMap, true)
		remapField(row, "evidence_activity_id", activityMap, true)
		remapField(row, "similar_to", findingMap, true)
	}); err != nil {
		return err
	}
	if err := set("task_asset_links", func(row map[string]any) {
		row["task_id"] = newTaskID
		remapField(row, "source_node_id", nodeMap, true)
	}); err != nil {
		return err
	}
	if err := set("llm_usage", func(row map[string]any) {
		row["task_id"] = strconv.FormatInt(newTaskID, 10)
		row["exploration_id"] = newExpID
	}); err != nil {
		return err
	}
	for _, name := range []string{"skill_usage", "tool_usage"} {
		if err := set(name, func(row map[string]any) {
			row["task_id"] = newTaskID
			row["exploration_id"] = newExpID
			remapField(row, "intent_id", nodeMap, true)
		}); err != nil {
			return err
		}
	}
	return nil
}

// remapField rewrites an integer id column through a map. When the id is not in
// the map: nullIfMissing leaves the row's value as SQL NULL (for soft / optional
// references); otherwise the original value is kept (a required FK whose target
// must have been inserted already — an unmapped value then fails loudly at
// insert, which is the correct signal that the archive is inconsistent).
func remapField(row map[string]any, key string, mapping map[int64]int64, nullIfMissing bool) {
	old, ok := jsonInt64(row[key])
	if !ok || old == 0 {
		return
	}
	if replacement, exists := mapping[old]; exists {
		row[key] = replacement
		return
	}
	if nullIfMissing {
		row[key] = nil
	}
}

// retargetTaskRows rewrites the task_id of every row to the new task id and
// returns the re-encoded JSON, so the restore helpers (which read task_id from
// the row) target the imported task.
func retargetTaskRows(raw json.RawMessage, newTaskID int64) json.RawMessage {
	rows, err := decodeArchiveRows(raw)
	if err != nil || len(rows) == 0 {
		return raw
	}
	for _, row := range rows {
		row["task_id"] = newTaskID
	}
	out, err := json.Marshal(rows)
	if err != nil {
		return raw
	}
	return out
}

func insertImportedExploration(tx *sql.Tx, raw json.RawMessage, newExpID int64) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return fmt.Errorf("expected exactly one exploration row, got %d", len(rows))
	}
	row := rows[0]
	row["id"] = newExpID
	encoded, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO explorations SELECT * FROM json_populate_record(NULL::explorations,$1::json)`, string(encoded))
	return err
}

func insertImportedTask(tx *sql.Tx, raw json.RawMessage, newTaskID, newExpID, remaining int64) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("expected exactly one task row, got %d", len(rows))
	}
	warnings := []string{}
	row := rows[0]
	row["id"] = newTaskID
	row["exploration_id"] = newExpID
	// An imported task starts paused and out of any queue; it never carries a
	// cross-instance parent reference or soft-delete/archive marker.
	row["paused"] = true
	row["queued"] = false
	row["queued_at"] = nil
	row["queue_mode"] = ""
	row["parent_ref"] = nil
	row["deleted_at"] = nil
	row["archived_at"] = nil

	if id, _ := jsonInt64(row["category_id"]); id > 0 && !rowExists(tx, "task_categories", id) {
		row["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task category %d does not exist on this instance; imported as uncategorized", id))
	}
	if id, _ := jsonInt64(row["company_id"]); id > 0 && !rowExists(tx, "companies", id) {
		row["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task company %d does not exist on this instance; company association skipped", id))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		if id, _ := jsonInt64(row[key]); id > 0 && !rowExists(tx, "llm_profiles", id) {
			row[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM profile %d does not exist on this instance; removed from the imported task configuration", id))
		}
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO tasks SELECT * FROM json_populate_record(NULL::tasks,$1::json)`, string(encoded)); err != nil {
		return nil, err
	}
	if remaining > 0 {
		if _, err := tx.Exec(`UPDATE tasks SET deadline_at=now()+make_interval(secs=>$2::double precision) WHERE id=$1`, newTaskID, remaining); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func insertImportedTaskAssetLinks(tx *sql.Tx, raw json.RawMessage, newTaskID int64) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	// The assets.task_ids trigger may already have auto-created a 'system' link
	// for this (task_id, asset_id) pair, so skip collisions instead of failing.
	_, err = tx.Exec(`INSERT INTO task_asset_links SELECT * FROM json_populate_recordset(NULL::task_asset_links,$1::json) ON CONFLICT (task_id,asset_id) DO NOTHING`, string(encoded))
	_ = newTaskID
	return err
}

// sessionKeyFor mirrors sidequestion.Parent.Key(); duplicated here to keep the
// db package from importing the sidequestion package.
func sessionKeyFor(conversationID, taskID, expID, intentID int64) string {
	if conversationID > 0 {
		return fmt.Sprintf("conv-%d", conversationID)
	}
	if intentID > 0 {
		return fmt.Sprintf("task-%d-exp-%d-worker-i%d", taskID, expID, intentID)
	}
	return fmt.Sprintf("task-%d-exp-%d-main", taskID, expID)
}

func insertImportedSideQuestions(tx *sql.Tx, tables map[string]json.RawMessage, newTaskID, newExpID int64, nodeMap map[int64]int64) error {
	sessions, err := decodeArchiveRows(tables["side_question_sessions"])
	if err != nil {
		return err
	}
	// old session_key -> new session_key, so requests can follow.
	keyMap := make(map[string]string, len(sessions))
	for _, row := range sessions {
		oldKey, _ := row["session_key"].(string)
		row["task_id"] = newTaskID
		row["exploration_id"] = newExpID
		row["conversation_id"] = nil
		var newIntent int64
		if intent, ok := jsonInt64(row["intent_id"]); ok && intent > 0 {
			if mapped, exists := nodeMap[intent]; exists {
				newIntent = mapped
				row["intent_id"] = mapped
			} else {
				row["intent_id"] = nil
			}
		}
		newKey := sessionKeyFor(0, newTaskID, newExpID, newIntent)
		keyMap[oldKey] = newKey
		row["session_key"] = newKey
		if snapshot, ok := row["snapshot"].(map[string]any); ok {
			if parent, ok := snapshot["parent"].(map[string]any); ok {
				parent["conversation_id"] = 0
				parent["task_id"] = newTaskID
				parent["exploration_id"] = newExpID
				if newIntent > 0 {
					parent["intent_id"] = newIntent
				} else {
					parent["intent_id"] = 0
				}
			}
		}
	}
	if len(sessions) > 0 {
		encoded, err := json.Marshal(sessions)
		if err != nil {
			return err
		}
		if err := insertArchiveRows(tx, "side_question_sessions", encoded); err != nil {
			return fmt.Errorf("import side_question_sessions: %w", err)
		}
	}

	requests, err := decodeArchiveRows(tables["side_question_requests"])
	if err != nil {
		return err
	}
	if len(requests) == 0 {
		return nil
	}
	// Reserve fresh ordinals; regenerate the TEXT id to avoid cross-instance
	// collisions; follow the regenerated session_key.
	ordinals, err := reserveSerialIDs(tx, "side_question_requests", "ordinal", len(requests))
	if err != nil {
		return err
	}
	for i, row := range requests {
		row["ordinal"] = ordinals[i]
		row["id"] = fmt.Sprintf("import-%d-%d", newTaskID, ordinals[i])
		if oldKey, ok := row["session_key"].(string); ok {
			if newKey, exists := keyMap[oldKey]; exists {
				row["session_key"] = newKey
			}
		}
	}
	encoded, err := json.Marshal(requests)
	if err != nil {
		return err
	}
	if err := insertArchiveRows(tx, "side_question_requests", encoded); err != nil {
		return fmt.Errorf("import side_question_requests: %w", err)
	}
	return nil
}

// importFindingTrafficTx mirrors restoreFindingTrafficTx but remaps each binding
// to the new finding id and verifies ownership against the new task id. Evidence
// snapshots are content-addressed and inserted unchanged.
func importFindingTrafficTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot, newTaskID int64, findingMap map[int64]int64) error {
	snapshots, err := ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, v := range snapshots {
		if allowed[v.ID] {
			return errors.New("duplicate archived evidence snapshot")
		}
		allowed[v.ID] = true
		if err := InsertEvidenceSnapshotTx(tx, v); err != nil {
			return err
		}
	}
	rows, err := decodeArchiveRows(snapshot.Tables["finding_traffic_bindings"])
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	if snapshot.FormatVersion < 3 {
		return ErrTaskArchiveFormatMismatch
	}
	ordinals, err := reserveSerialIDs(tx, "finding_traffic_bindings", "id", len(rows))
	if err != nil {
		return err
	}
	for i, row := range rows {
		row["id"] = ordinals[i]
		oldFinding, ok := jsonInt64(row["finding_id"])
		if !ok {
			return errors.New("invalid archived evidence finding id")
		}
		newFinding, exists := findingMap[oldFinding]
		if !exists {
			return fmt.Errorf("evidence references finding outside archived task: %d", oldFinding)
		}
		row["finding_id"] = newFinding
		sid, _ := row["snapshot_id"].(string)
		role, _ := row["role"].(string)
		if !allowed[sid] || !ValidTrafficRole(role) {
			return errors.New("invalid archived evidence binding")
		}
		var owned bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, newFinding, newTaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("evidence references finding outside imported task: %d", newFinding)
		}
	}
	encoded, _ := json.Marshal(rows)
	if _, err := tx.Exec(`INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json)`, string(encoded)); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`)
	return err
}

// importInterceptRows rewrites intercept_pending for the new task: a reserved id,
// the new task id, a rule reference only when it still exists, and no
// conversation link; then reuses restore's status/audit normalization.
func importInterceptRows(tx *sql.Tx, raw json.RawMessage, newTaskID int64) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	ids, err := reserveSerialIDs(tx, "intercept_pending", "id", len(rows))
	if err != nil {
		return err
	}
	for i, row := range rows {
		row["id"] = ids[i]
		row["task_id"] = strconv.FormatInt(newTaskID, 10)
		row["conversation_id"] = nil
		if ruleID, ok := jsonInt64(row["rule_id"]); ok && ruleID > 0 {
			var exists bool
			_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE id=$1)`, ruleID).Scan(&exists)
			if !exists {
				row["rule_id"] = nil
			}
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	return restoreInterceptRows(tx, encoded)
}

var workerSessionSuffix = regexp.MustCompile(`-i(\d+)`)

// rewriteSessionID carries a worker session / transcript identifier across
// instances: the exploration token exp<old> becomes exp<new>, and each -i<node>
// worker suffix is mapped through nodeMap. It is best-effort continuity for an
// audit log (session_id is not a foreign key); an unmapped node id is left as
// written.
func rewriteSessionID(value string, oldExp, newExp int64, nodeMap map[int64]int64) string {
	if value == "" {
		return value
	}
	oldToken := fmt.Sprintf("exp%d", oldExp)
	if strings.HasPrefix(value, oldToken) {
		rest := value[len(oldToken):]
		if rest == "" || rest[0] < '0' || rest[0] > '9' { // don't corrupt exp123 when old is exp12
			value = fmt.Sprintf("exp%d", newExp) + rest
		}
	}
	return workerSessionSuffix.ReplaceAllStringFunc(value, func(match string) string {
		old, err := strconv.ParseInt(match[2:], 10, 64)
		if err != nil {
			return match
		}
		if mapped, ok := nodeMap[old]; ok {
			return fmt.Sprintf("-i%d", mapped)
		}
		return match
	})
}

func insertImportedLLMRecordsTable(tx *sql.Tx, raw json.RawMessage, newTaskID, oldExp, newExp int64, nodeMap map[int64]int64) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		prepareImportedLLMRecord(row, newTaskID, oldExp, newExp, nodeMap)
		if err := insertImportedLLMRecordRow(tx, row); err != nil {
			return err
		}
	}
	return nil
}

func insertImportedLLMRecordsStream(tx *sql.Tx, reader io.Reader, newTaskID, oldExp, newExp int64, nodeMap map[int64]int64) (int64, error) {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	var count int64
	for {
		var row map[string]any
		if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		if row == nil {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		prepareImportedLLMRecord(row, newTaskID, oldExp, newExp, nodeMap)
		if err := insertImportedLLMRecordRow(tx, row); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func prepareImportedLLMRecord(row map[string]any, newTaskID, oldExp, newExp int64, nodeMap map[int64]int64) {
	// Drop the source id so a fresh serial is assigned (nothing references it).
	delete(row, "id")
	row["task_id"] = strconv.FormatInt(newTaskID, 10)
	if session, ok := row["session_id"].(string); ok {
		row["session_id"] = rewriteSessionID(session, oldExp, newExp, nodeMap)
	}
}

// insertImportedLLMRecordRow inserts one record naming only the columns present
// in the row, so the omitted id (and any newer column) takes its SQL default.
func insertImportedLLMRecordRow(tx *sql.Tx, row map[string]any) error {
	if len(row) == 0 {
		return nil
	}
	columns := make([]string, 0, len(row))
	for key := range row {
		columns = append(columns, key)
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		return err
	}
	quoted := make([]string, len(columns))
	for i, c := range columns {
		quoted[i] = `"` + strings.ReplaceAll(c, `"`, `""`) + `"`
	}
	list := strings.Join(quoted, ",")
	stmt := fmt.Sprintf(`INSERT INTO llm_records (%s) SELECT %s FROM json_populate_record(NULL::llm_records,$1::json)`, list, list)
	_, err = tx.Exec(stmt, string(encoded))
	return err
}
