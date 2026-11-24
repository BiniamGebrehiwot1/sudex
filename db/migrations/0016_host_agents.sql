-- Host collector agents: lightweight binaries enrolled onto an in-scope host to
-- report observed assets back into a single task. Enrollment is operator-driven:
-- the operator mints a task-scoped, revocable enrollment token; an agent trades it
-- for an opaque bearer that can only enroll and report for that one task. Neither
-- the enrollment token nor the agent bearer is stored in the clear: only the
-- SHA-256 hash of each is kept, so a database leak yields no usable credential and
-- never the operator session token.

CREATE TABLE IF NOT EXISTS agent_enroll_tokens (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,              -- sha256 hex of the plaintext token
    label       TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ,                       -- NULL = no expiry
    revoked     BOOLEAN NOT NULL DEFAULT FALSE,
    use_count   INTEGER NOT NULL DEFAULT 0,        -- number of agents enrolled with it
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS agent_enroll_tokens_task_idx ON agent_enroll_tokens(task_id);

CREATE TABLE IF NOT EXISTS host_agents (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name        TEXT NOT NULL DEFAULT '',
    token_hash  TEXT NOT NULL UNIQUE,              -- sha256 hex of the agent bearer
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    host_info   JSONB NOT NULL DEFAULT '{}'::jsonb, -- hostname, os, ips reported by the agent
    last_seen   TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS host_agents_task_idx ON host_agents(task_id);
