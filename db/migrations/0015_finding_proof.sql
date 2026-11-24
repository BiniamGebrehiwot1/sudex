-- Where a finding's evidence text came from, decided by the server when the finding
-- is recorded: 'recorded_activity' (it quotes a tool result of its intent) or
-- 'unverified'. Empty on findings recorded before this column existed.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_origin TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_activity_id BIGINT;
-- The earlier finding this one looks like (no foreign key: the row it names can be
-- archived or deleted), why, and whether an operator ruled the likeness out.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS similar_to BIGINT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS similar_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS similar_dismissed BOOLEAN NOT NULL DEFAULT false;

-- A retest is started by an operator ('manual') or as the automatic second check of
-- a new finding ('second_check'). evidence_tied: the verdict's evidence quotes a tool
-- result of its own session. Retests recorded before this column are not tied.
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE finding_retests ADD COLUMN IF NOT EXISTS evidence_tied BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_origin_check;
ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_origin_check CHECK (origin IN ('manual','second_check'));
ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check;
ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check
    CHECK (verdict IN ('','reproduced','fixed','not_reproduced','inconclusive'));
CREATE INDEX IF NOT EXISTS idx_finding_retests_origin ON finding_retests(origin, created_at);
