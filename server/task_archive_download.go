package server

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	pgdb "sudex/db"
)

// GET /api/task-archives/{id}/download — stream the finished .tar.zst package so
// an operator can carry a complete test to another instance (see the
// cross-instance importer). The package is the exact bytes produced by the
// archive worker; nothing is re-packaged here. Only a finished ("ready")
// archive has a package to serve.
//
// For a local archive the bytes are served straight off disk. For an archive
// that lives in object storage (s3://…) it is downloaded to a short-lived temp
// file first, verified against the stored checksum by Download, then streamed
// and removed. This reuses the exact fetch the restore worker uses.
func (s *Server) downloadTaskArchive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid archive id")
		return
	}
	item, err := s.m.pg.GetTaskArchive(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if item == nil {
		writeErr(w, 404, "archive not found")
		return
	}
	if item.State != pgdb.ArchiveReady || strings.TrimSpace(item.ArchivePath) == "" {
		writeErr(w, 409, "archive package is not ready to download")
		return
	}

	localPath := item.ArchivePath
	if strings.HasPrefix(item.ArchivePath, "s3://") {
		if s.archiveStore == nil {
			writeErr(w, 503, "archive object storage is not configured")
			return
		}
		tmpDir, err := os.MkdirTemp(filepath.Join(taskArchiveRoot(s.m.dir), ".download"), fmt.Sprintf("%d-", id))
		if err != nil {
			// The .download parent may not exist yet; create it and retry once.
			if mkErr := os.MkdirAll(filepath.Join(taskArchiveRoot(s.m.dir), ".download"), archiveDirMode); mkErr != nil {
				writeErr(w, 500, mkErr.Error())
				return
			}
			tmpDir, err = os.MkdirTemp(filepath.Join(taskArchiveRoot(s.m.dir), ".download"), fmt.Sprintf("%d-", id))
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		localPath = filepath.Join(tmpDir, "download.tar.zst")
		if err := s.archiveStore.Download(r.Context(), item.ArchivePath, localPath, item.SHA256, item.CompressedSize); err != nil {
			writeErr(w, 502, err.Error())
			return
		}
	} else {
		if err := validateArchivePath(s.m.dir, item.ArchivePath); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		fi, statErr := os.Stat(localPath)
		if statErr != nil || fi.IsDir() {
			writeErr(w, 404, "archive package file is missing")
			return
		}
	}

	name := fmt.Sprintf("sudex-task-%d-archive-%d.tar.zst", item.TaskID, item.ID)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition",
		"attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	if item.SHA256 != "" {
		// Lets the operator verify the package end-to-end before importing it.
		w.Header().Set("X-Sudex-Archive-SHA256", item.SHA256)
	}
	http.ServeFile(w, r, localPath)
}
