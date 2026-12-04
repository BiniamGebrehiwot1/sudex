# Cross-instance test export / import

A finished test (a task with its exploration graph, findings, activity, LLM
records, traffic + evidence, side-chat sessions and workspace/transcript files)
can be **exported** as a single `.tar.zst` package and **imported** onto a
different Sudex instance, where it is recreated as a brand-new task — "exactly
how it was", but with fresh ids so it never collides with or overwrites anything
already on the target.

This reuses the existing task-archive package format (the same `.tar.zst` the
cold-archive worker writes). Export is a straight download of that package;
import is a new, cross-instance recreation path that runs alongside the existing
same-instance restore.

## Export

- **`GET /api/task-archives/{id}/download`** streams a finished (`ready`)
  archive's package as `application/octet-stream`
  (`sudex-task-<task>-archive-<id>.tar.zst`), with the package checksum in an
  `X-Sudex-Archive-SHA256` header. A local package is served off disk; an
  object-storage (`s3://…`) package is downloaded and verified first (the same
  fetch the restore worker uses), then streamed.
- UI: a **Download** action on every `ready` row of the Task Archives panel.
- A task must be archived first (the package only exists once the archive worker
  has written it).

## Import

- **`POST /api/task-archives/import`** (multipart, field `file`) accepts a
  package exported from any instance and recreates it as a new task. Returns
  `{task_id, exploration_id, warnings}`.
- UI: an **Import package** button in the Task Archives panel header.

### The package is untrusted

An uploaded package is treated as hostile input:

- The request body is capped (4 GiB) before anything touches disk.
- It is extracted with the **same** path-traversal-safe,
  decompression-bomb-bounded extractor the restore worker uses
  (`extractTaskArchivePackage`), with no expected checksum (a cross-instance
  package carries none this instance recorded) — the file-count / byte ceilings
  and path-safety checks still apply.
- `manifest.json` is parsed and its format version + streamed-table metadata are
  validated before a single row is read.

### Fresh ids, remapped references

Restore is same-instance (it asserts the package's task/exploration ids and
preserves every id). Import is the opposite: the package came from another
instance, so every `BIGSERIAL` id may already be taken here. `ReserveImportTarget`
reserves a fresh task id, exploration id, and a new id for every exploration
node up front (so the file installer and the database agree), then
`ImportTaskArchiveCrossInstance` renumbers the remaining tables and rewrites
every foreign key and embedded reference:

- **nodeMap** (exploration node renumber) drives exploration edges, anchors,
  activity, findings, task-asset links, skill/tool usage, side-question intent
  ids, and the `-i<node>` worker suffix in transcript/session ids.
- **findingMap** / **activityMap** drive finding-traffic bindings and the soft
  `findings.similar_to` / `findings.evidence_activity_id` references.
- **assetMap** (natural-key match or fresh id, reused from restore) drives asset
  ids in anchors, links, node payloads and findings.
- Side-question `session_key`s are regenerated from the new ids and the embedded
  snapshot `parent` is rewritten; side-question request ids/ordinals are
  reissued.
- LLM records get fresh serial ids (nothing references them); their task id and
  session id are rewritten per row.

References that cannot cross instances are dropped with a warning (surfaced to
the operator), exactly as restore drops them: a source task for inheritance
(`task_relations`), and a deleted/absent LLM profile, company or task category.
The manifest carries only ids (no profile/company/category names), so these are
resolved only when the same id exists on the target; otherwise they are nulled.

### Portable payload

- **Evidence** bodies are content-addressed (keyed by request/response hash) —
  installed unchanged via `WithInstalledSnapshots`.
- **Traffic** is host-keyed and content-addressed — imported idempotently
  (`ImportArchive`, INSERT-or-ignore).
- **Workspace / spill / transcript files** are keyed by task and exploration /
  node ids: the extraction's id-keyed entries are renamed to the new ids
  (`remapImportedArchiveFiles`) before the shared `installTaskArchiveFiles`
  moves them, with the same staged-move + rollback journal as restore.

### Atomicity

Ordering mirrors the restore worker: traffic (idempotent) and files are staged
first, then the database import runs inside the evidence-install wrapper. On any
database failure the staged file moves are rolled back, so a failed import
leaves nothing behind. The imported task is created **paused**, so nothing
auto-runs on arrival.

## Touched files

- `server/task_archive_download.go` — the export endpoint.
- `server/task_archive_import.go` — the import endpoint (upload, safe
  extraction, manifest validation), the orchestration, and the file-remap.
- `db/task_archives_import.go` — `ReserveImportTarget` +
  `ImportTaskArchiveCrossInstance` (the id/FK/embedded-reference remap and
  inserts), reusing restore's helpers (`restoreArchiveAssets`,
  `remapArchiveAssetReferences`, `restoreTaskRelations`, `restoreTaskScopes`,
  `restoreTaskLLMProfiles`, `restoreInterceptRows`).
- `server/server.go` — routes `GET …/download` and `POST …/import`.
- `web/src/lib/api.ts`, `web/src/app/(main)/function/tasks/page.tsx` — the
  Download row action and the Import package button.

## Not done / verify

- Full e2e (real Postgres + a real exported package round-tripped to a second
  instance) has not been run here — that needs the Docker/Postgres environment.
  Backend `go build` / `go vet` and the web typecheck (`tsc --noEmit`) pass; the
  no-DB `sidequestion` unit tests pass. DB-backed tests require a running
  Postgres and were not executed.
