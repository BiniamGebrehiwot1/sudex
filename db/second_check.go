package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SecondCheckUsage is what the automatic second check has done.
type SecondCheckUsage struct {
	Today   int `json:"today"`   // started since local midnight of the database
	Running int `json:"running"` // pending or running now
}

// SecondCheckUsage counts the second checks of today and the active ones.
func (d *DB) SecondCheckUsage(ctx context.Context) (u SecondCheckUsage, err error) {
	err = d.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE created_at >= date_trunc('day', now())),
	 count(*) FILTER (WHERE status IN ('pending','running')) FROM finding_retests WHERE origin='second_check'`).Scan(&u.Today, &u.Running)
	return u, err
}

// NextSecondCheck returns the finding to check next, 0 when none is due: reported
// after since, old enough for its own reporting to have finished, still untriaged, of a
// wanted severity, not a likely duplicate, and never retested. A finding of a paused
// task waits: the operator has asked for quiet. The most severe goes first.
func (d *DB) NextSecondCheck(ctx context.Context, severities []string, since time.Time, settle time.Duration) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT f.id FROM findings f JOIN tasks t ON t.id=f.task_id
	WHERE f.severity = ANY($1) AND COALESCE(f.status,'pending')='pending' AND f.verification_status <> 'false_positive'
	  AND f.created_at > $2 AND f.created_at < now() - make_interval(secs => $3)
	  AND NOT t.paused
	  AND (f.similar_to IS NULL OR f.similar_dismissed)
	  AND NOT EXISTS (SELECT 1 FROM finding_retests r WHERE r.finding_id=f.id)
	ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, f.id LIMIT 1`,
		severities, since, settle.Seconds()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}
