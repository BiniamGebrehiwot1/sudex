package db

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Host collector agents (PR1: enrollment + skeleton).
//
// A host agent is a lightweight binary dropped on an in-scope host that reports
// observed assets back into a single task. Enrollment is operator-driven and the
// trust model is deliberately narrow:
//
//   - The operator mints a task-scoped enrollment token (CreateEnrollToken). It is
//     revocable and optionally time-limited, and it only ever lets a caller enroll
//     against the one task it was minted for.
//   - An agent trades the enrollment token for an opaque bearer (EnrollHostAgent),
//     which authenticates only the agent-facing routes (enroll report / heartbeat)
//     for that same task. It is never the operator session token, so an agent host
//     compromise cannot escalate to the console.
//
// Neither secret is stored in the clear: only its SHA-256 hash is kept, so a
// database leak yields no usable token.

// prefixes make a leaked token recognisable in logs/configs without weakening it.
const (
	enrollTokenPrefix = "sdxe_" // enrollment token (operator -> agent)
	agentTokenPrefix  = "sdxa_" // agent bearer (agent -> server)
	tokenRandomBytes  = 32      // 256 bits of entropy
)

var (
	// ErrEnrollToken is returned when an enrollment token is unknown, revoked or expired.
	ErrEnrollToken = errors.New("enrollment token is invalid, revoked or expired")
	// ErrAgentToken is returned when an agent bearer does not match an active agent.
	ErrAgentToken = errors.New("agent token is invalid or revoked")
)

// EnrollToken is an operator-minted, task-scoped credential an agent presents once
// to enroll. The plaintext is returned only at creation; afterwards only its hash
// is known.
type EnrollToken struct {
	ID        int64      `json:"id"`
	TaskID    int64      `json:"task_id"`
	Label     string     `json:"label"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Revoked   bool       `json:"revoked"`
	UseCount  int        `json:"use_count"`
	CreatedAt time.Time  `json:"created_at"`
}

// HostAgent is an enrolled collector. Its token hash never leaves the database.
type HostAgent struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Name      string          `json:"name"`
	Status    string          `json:"status"` // active | revoked
	HostInfo  json.RawMessage `json:"host_info"`
	LastSeen  *time.Time      `json:"last_seen,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// scanHostAgent reads one host_agents row (columns in the order used throughout
// this file). host_info is a jsonb column, so it is scanned into a byte slice
// first and then wrapped, matching the convention in exploration.go.
func scanHostAgent(sc interface{ Scan(...any) error }) (HostAgent, error) {
	var a HostAgent
	var hostInfo []byte
	if err := sc.Scan(&a.ID, &a.TaskID, &a.Name, &a.Status, &hostInfo, &a.LastSeen, &a.CreatedAt); err != nil {
		return HostAgent{}, err
	}
	a.HostInfo = json.RawMessage(hostInfo)
	return a, nil
}

// newToken generates a random token with the given prefix and returns the
// plaintext together with its SHA-256 hex hash.
func newToken(prefix string) (plaintext, hash string, err error) {
	buf := make([]byte, tokenRandomBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	plaintext = prefix + hex.EncodeToString(buf)
	hash = hashToken(plaintext)
	return plaintext, hash, nil
}

// hashToken returns the SHA-256 hex of a token's plaintext. The token carries
// 256 bits of entropy, so a plain hash lookup (not a password KDF) is sufficient.
func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(plaintext)))
	return hex.EncodeToString(sum[:])
}

// CreateEnrollToken mints a new enrollment token for a task. ttl == 0 means no
// expiry. The returned string is the plaintext token, shown to the operator once.
func (d *DB) CreateEnrollToken(taskID int64, label string, ttl time.Duration) (plaintext string, tok EnrollToken, err error) {
	if taskID <= 0 {
		return "", EnrollToken{}, errors.New("task id is required")
	}
	plaintext, hash, err := newToken(enrollTokenPrefix)
	if err != nil {
		return "", EnrollToken{}, err
	}
	var expires any
	if ttl > 0 {
		expires = time.Now().Add(ttl)
	}
	err = d.QueryRow(`
		INSERT INTO agent_enroll_tokens (task_id, token_hash, label, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id, task_id, label, expires_at, revoked, use_count, created_at`,
		taskID, hash, strings.TrimSpace(label), expires).
		Scan(&tok.ID, &tok.TaskID, &tok.Label, &tok.ExpiresAt, &tok.Revoked, &tok.UseCount, &tok.CreatedAt)
	if err != nil {
		return "", EnrollToken{}, err
	}
	return plaintext, tok, nil
}

// ListEnrollTokens returns a task's enrollment tokens, newest first (no plaintext).
func (d *DB) ListEnrollTokens(taskID int64) ([]EnrollToken, error) {
	rows, err := d.Query(`
		SELECT id, task_id, label, expires_at, revoked, use_count, created_at
		FROM agent_enroll_tokens WHERE task_id = $1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollToken
	for rows.Next() {
		var t EnrollToken
		if err := rows.Scan(&t.ID, &t.TaskID, &t.Label, &t.ExpiresAt, &t.Revoked, &t.UseCount, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeEnrollToken marks an enrollment token unusable. Already-enrolled agents
// are unaffected (they hold their own bearers); revoke those separately.
func (d *DB) RevokeEnrollToken(taskID, tokenID int64) error {
	res, err := d.Exec(`UPDATE agent_enroll_tokens SET revoked = TRUE WHERE id = $1 AND task_id = $2`, tokenID, taskID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("enrollment token not found")
	}
	return nil
}

// EnrollHostAgent validates an enrollment token's plaintext and, if good, creates
// a host_agents row with a fresh bearer. It returns the created agent and the
// plaintext bearer (shown to the agent once). The enroll token's use_count is
// bumped in the same transaction. All validation (unknown / revoked / expired) is
// reported as ErrEnrollToken so a caller cannot distinguish the cases.
func (d *DB) EnrollHostAgent(enrollPlaintext, name string, hostInfo json.RawMessage) (agent HostAgent, bearer string, err error) {
	tx, err := d.Begin()
	if err != nil {
		return HostAgent{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var taskID, tokenID int64
	var revoked bool
	var expires *time.Time
	err = tx.QueryRow(`
		SELECT id, task_id, revoked, expires_at FROM agent_enroll_tokens
		WHERE token_hash = $1 FOR UPDATE`, hashToken(enrollPlaintext)).
		Scan(&tokenID, &taskID, &revoked, &expires)
	if err != nil {
		return HostAgent{}, "", ErrEnrollToken
	}
	if revoked || (expires != nil && time.Now().After(*expires)) {
		return HostAgent{}, "", ErrEnrollToken
	}

	bearer, bearerHash, err := newToken(agentTokenPrefix)
	if err != nil {
		return HostAgent{}, "", err
	}
	if len(hostInfo) == 0 {
		hostInfo = json.RawMessage(`{}`)
	}
	agent, err = scanHostAgent(tx.QueryRow(`
		INSERT INTO host_agents (task_id, name, token_hash, host_info, last_seen)
		VALUES ($1, $2, $3, $4, now())
		RETURNING id, task_id, name, status, host_info, last_seen, created_at`,
		taskID, strings.TrimSpace(name), bearerHash, []byte(hostInfo)))
	if err != nil {
		return HostAgent{}, "", err
	}
	if _, err = tx.Exec(`UPDATE agent_enroll_tokens SET use_count = use_count + 1 WHERE id = $1`, tokenID); err != nil {
		return HostAgent{}, "", err
	}
	if err = tx.Commit(); err != nil {
		return HostAgent{}, "", err
	}
	return agent, bearer, nil
}

// HostAgentByToken resolves an agent bearer to its active row for request auth.
// A revoked agent is treated as unknown.
func (d *DB) HostAgentByToken(bearerPlaintext string) (HostAgent, error) {
	if strings.TrimSpace(bearerPlaintext) == "" {
		return HostAgent{}, ErrAgentToken
	}
	a, err := scanHostAgent(d.QueryRow(`
		SELECT id, task_id, name, status, host_info, last_seen, created_at
		FROM host_agents WHERE token_hash = $1 AND status = 'active'`, hashToken(bearerPlaintext)))
	if err != nil {
		return HostAgent{}, ErrAgentToken
	}
	return a, nil
}

// TouchHostAgent records a heartbeat: bumps last_seen and, when hostInfo is
// non-empty, refreshes the stored host facts.
func (d *DB) TouchHostAgent(id int64, hostInfo json.RawMessage) error {
	if len(hostInfo) == 0 {
		_, err := d.Exec(`UPDATE host_agents SET last_seen = now() WHERE id = $1`, id)
		return err
	}
	_, err := d.Exec(`UPDATE host_agents SET last_seen = now(), host_info = $2 WHERE id = $1`, id, []byte(hostInfo))
	return err
}

// ListHostAgents returns agents, newest first. taskID == 0 lists every task's.
func (d *DB) ListHostAgents(taskID int64) ([]HostAgent, error) {
	q := `SELECT id, task_id, name, status, host_info, last_seen, created_at FROM host_agents`
	args := []any{}
	if taskID > 0 {
		q += ` WHERE task_id = $1`
		args = append(args, taskID)
	}
	q += ` ORDER BY id DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostAgent
	for rows.Next() {
		a, err := scanHostAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RevokeHostAgent disables an enrolled agent. Its bearer stops authenticating
// immediately (HostAgentByToken only returns active rows).
func (d *DB) RevokeHostAgent(id int64) error {
	res, err := d.Exec(`UPDATE host_agents SET status = 'revoked' WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("host agent %d not found", id)
	}
	return nil
}
