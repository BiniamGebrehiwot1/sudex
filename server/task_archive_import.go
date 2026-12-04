package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	pgdb "sudex/db"
)

// maxArchiveImportUpload caps an uploaded archive package. The extractor applies
// its own decompression-bomb limits (maxArchiveFiles / maxArchiveBytes) once the
// bytes are on disk; this bounds the request body itself so a hostile upload
// cannot exhaust disk before extraction even runs.
const maxArchiveImportUpload = 4 << 30 // 4 GiB

// POST /api/task-archives/import — multipart form field "file": a .tar.zst
// package exported by GET /api/task-archives/{id}/download, possibly produced on
// another instance. It is recreated here as a brand-new task (fresh IDs), not
// merged over an existing one, so importing the same package twice yields two
// independent tasks and never clobbers live data.
//
// The uploaded package is UNTRUSTED. It is extracted with the same
// path-traversal-safe, decompression-bomb-bounded extractor the restore worker
// uses (with no expected checksum, since a cross-instance package has none that
// matches this instance's records), the manifest is validated before any row is
// read, and the cross-instance importer allocates new IDs and remaps every
// reference rather than trusting the ids in the package.
func (s *Server) importTaskArchive(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxArchiveImportUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	hdr := files[0]

	importParent := filepath.Join(taskArchiveRoot(s.m.dir), ".import")
	if err := os.MkdirAll(importParent, archiveDirMode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	staging, err := os.MkdirTemp(importParent, "upload-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() { _ = os.RemoveAll(staging) }()

	packagePath := filepath.Join(staging, "import.tar.zst")
	if err := saveUpload(hdr, packagePath); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}

	extracted := filepath.Join(staging, "extracted")
	// Empty expected SHA: a cross-instance package carries no checksum that this
	// instance recorded. The extractor still enforces path-safety and the
	// file-count / byte ceilings, which is what matters for an untrusted upload.
	if err := extractTaskArchivePackage(packagePath, "", extracted); err != nil {
		writeErr(w, 400, "archive package could not be extracted: "+err.Error())
		return
	}

	manifestRaw, err := os.ReadFile(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		writeErr(w, 400, "archive package is missing manifest.json")
		return
	}
	var snapshot pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &snapshot); err != nil {
		writeErr(w, 400, "archive manifest is not valid JSON: "+err.Error())
		return
	}
	if !pgdb.IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		writeErr(w, 400, fmt.Sprintf("archive format version %d is not supported by this instance", snapshot.FormatVersion))
		return
	}
	// A cross-instance package may only carry the one streamed table the writer
	// produces; reject anything unexpected before touching the database.
	streamedLLM, hasStreamedLLM := snapshot.StreamedTables["llm_records"]
	if len(snapshot.StreamedTables) > 0 &&
		(snapshot.FormatVersion < 2 || !hasStreamedLLM || len(snapshot.StreamedTables) != 1 ||
			streamedLLM != pgdb.TaskArchiveLLMRecordsPath) {
		writeErr(w, 400, "archive manifest references unexpected streamed tables")
		return
	}

	result, err := s.importExtractedArchive(r.Context(), &snapshot, extracted)
	if err != nil {
		writeErr(w, 500, "archive import failed: "+err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// importResult is what the importer reports back to the operator: where the
// recreated test now lives on this instance, and any associations that could
// not be carried across (a referenced LLM profile, company or category that does
// not exist here).
type importResult struct {
	TaskID        int64    `json:"task_id"`
	ExplorationID int64    `json:"exploration_id"`
	Warnings      []string `json:"warnings"`
}

// importExtractedArchive recreates the archived test as a new task on this
// instance: it reserves a fresh task + exploration + node ids, remaps every id
// in the snapshot's tables to the new ids (resolving cross-instance references
// such as LLM profiles / companies / categories where they exist, nulling what
// does not), then installs the portable payload — content-addressed evidence,
// host-keyed traffic, and the workspace / transcript files under the new task's
// paths.
//
// Ordering mirrors the restore worker: traffic (idempotent) and files are
// installed first, then the database import runs inside the evidence-install
// wrapper; on database failure the staged file moves are rolled back, so a
// failed import leaves nothing behind.
func (s *Server) importExtractedArchive(ctx context.Context, snapshot *pgdb.TaskArchiveSnapshot, extracted string) (*importResult, error) {
	remap, err := s.m.pg.ReserveImportTarget(snapshot)
	if err != nil {
		return nil, err
	}
	oldTaskID := strconv.FormatInt(snapshot.TaskID, 10)
	newTaskID := strconv.FormatInt(remap.NewTaskID, 10)

	// Host-keyed, content-addressed traffic carries no task/exploration id and is
	// imported idempotently (INSERT OR IGNORE), so it is safe before anything else.
	if s.m.traffic != nil {
		if _, err := s.m.traffic.ImportArchive(filepath.Join(extracted, "traffic")); err != nil {
			return nil, fmt.Errorf("import traffic: %w", err)
		}
	}

	// Rename the id-keyed workspace / spill / transcript entries inside the
	// extraction to the new ids, then install them with the shared installer.
	if err := remapImportedArchiveFiles(extracted, oldTaskID, newTaskID, snapshot.ExplorationID, remap.NewExpID, remap.NodeMap); err != nil {
		return nil, fmt.Errorf("prepare imported files: %w", err)
	}
	files, err := installTaskArchiveFiles(s.m.dir, extracted, newTaskID, 0, s.execPriv)
	if err != nil {
		return nil, fmt.Errorf("install imported files: %w", err)
	}

	// Open the streamed LLM records (format >= 2) for the database import.
	var llmRecords *os.File
	if relative, ok := snapshot.StreamedTables["llm_records"]; ok && relative != "" {
		llmRecords, err = os.Open(filepath.Join(extracted, filepath.FromSlash(relative)))
		if err != nil {
			_ = files.rollback()
			return nil, err
		}
		defer llmRecords.Close()
	}

	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		_ = files.rollback()
		return nil, err
	}

	var warnings []string
	importErr := s.evidenceStore().WithInstalledSnapshots(ctx, evidenceSnapshots, filepath.Join(extracted, "evidence"), func() error {
		var reader io.Reader
		if llmRecords != nil {
			reader = llmRecords
		}
		// Cross-instance: there is no local archive row carrying a remaining
		// timeout, and the task is imported paused, so no deadline is recomputed.
		var innerErr error
		warnings, innerErr = s.m.pg.ImportTaskArchiveCrossInstance(snapshot, 0, reader, remap)
		return innerErr
	})
	if importErr != nil {
		_ = files.rollback()
		return nil, importErr
	}
	if err := files.commit(); err != nil {
		return nil, err
	}

	// Make the imported task live immediately (it is paused; nothing auto-runs).
	s.loadRestoredTask(remap.NewTaskID)

	if warnings == nil {
		warnings = []string{}
	}
	return &importResult{TaskID: remap.NewTaskID, ExplorationID: remap.NewExpID, Warnings: warnings}, nil
}

var importWorkerDirRe = regexp.MustCompile(`^i(\d+)$`)
var importWorkerSuffixRe = regexp.MustCompile(`-i(\d+)`)

// remapImportedArchiveFiles renames the id-keyed entries inside the extraction
// so the shared installTaskArchiveFiles (which keys off the task id and copies
// transcripts by filename) lands everything under the new ids:
//   - files/tasks/<old> -> files/tasks/<new>, and its i<node> run dirs via nodeMap
//   - files/spill/tasks/<old> -> files/spill/tasks/<new>
//   - files/transcripts/exp<old>-... -> exp<new>-..., -i<node> suffixes via nodeMap
func remapImportedArchiveFiles(extracted, oldTaskID, newTaskID string, oldExp, newExp int64, nodeMap map[int64]int64) error {
	if oldTaskID != newTaskID {
		for _, base := range [][2]string{
			{filepath.Join(extracted, "files", "tasks", oldTaskID), filepath.Join(extracted, "files", "tasks", newTaskID)},
			{filepath.Join(extracted, "files", "spill", "tasks", oldTaskID), filepath.Join(extracted, "files", "spill", "tasks", newTaskID)},
		} {
			if err := renameIfExists(base[0], base[1]); err != nil {
				return err
			}
		}
	}
	// Rename i<node> run directories inside the (now new) workspace.
	workspace := filepath.Join(extracted, "files", "tasks", newTaskID)
	if entries, err := os.ReadDir(workspace); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if m := importWorkerDirRe.FindStringSubmatch(entry.Name()); m != nil {
				if old, convErr := strconv.ParseInt(m[1], 10, 64); convErr == nil {
					if mapped, ok := nodeMap[old]; ok {
						if err := renameIfExists(filepath.Join(workspace, entry.Name()), filepath.Join(workspace, fmt.Sprintf("i%d", mapped))); err != nil {
							return err
						}
					}
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Rename transcript files / sidechain dirs.
	transcripts := filepath.Join(extracted, "files", "transcripts")
	entries, err := os.ReadDir(transcripts)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		newName := remapTranscriptName(entry.Name(), oldExp, newExp, nodeMap)
		if newName != entry.Name() {
			if err := renameIfExists(filepath.Join(transcripts, entry.Name()), filepath.Join(transcripts, newName)); err != nil {
				return err
			}
		}
	}
	return nil
}

func renameIfExists(from, to string) error {
	if from == to {
		return nil
	}
	if _, err := os.Lstat(from); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("imported file target already exists in staging: %s", to)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(from, to)
}

// remapTranscriptName rewrites a transcript entry name from the old exploration
// and node ids to the new ones. Names are of the form exp<exp>-main.jsonl,
// exp<exp>-worker-i<node>.jsonl, exp<exp>-worker-i<node> (dir), etc.
func remapTranscriptName(name string, oldExp, newExp int64, nodeMap map[int64]int64) string {
	oldToken := fmt.Sprintf("exp%d", oldExp)
	if strings.HasPrefix(name, oldToken) {
		rest := name[len(oldToken):]
		if rest == "" || rest[0] < '0' || rest[0] > '9' { // avoid turning exp12 into the prefix of exp123
			name = fmt.Sprintf("exp%d", newExp) + rest
		}
	}
	return importWorkerSuffixRe.ReplaceAllStringFunc(name, func(match string) string {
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
