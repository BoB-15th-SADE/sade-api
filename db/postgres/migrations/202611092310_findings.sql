-- Stored findings (api.md 3-3장, 11-09). Safe to run again (python -m sade_common.migrate).
-- POST /policies/run, and GET /findings when the last evaluation is out of date, evaluate the enabled policies on
-- the latest result run and upsert here: found again → last_seen moves, first_seen and status stay. A finding no
-- longer found is left as it is (no automatic resolved).

-- id = first 16 hex of sha256(policy_id | target_kind | target_ref)
CREATE TABLE IF NOT EXISTS ops.findings (
    id                text        PRIMARY KEY,
    policy_id         text        NOT NULL,
    policy_name       text        NOT NULL,
    category          text        NOT NULL,
    owasp             text,
    severity          text        NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    target_kind       text        NOT NULL CHECK (target_kind IN ('api', 'flow')),
    target_ref        text        NOT NULL,  -- api_ref, or the flow edge id
    method            text,                  -- null for a flow edge
    path              text,                  -- path template; null for a flow edge
    label             text        NOT NULL,  -- "GET /path" or "source → target"
    evidence          text        NOT NULL,  -- the verdicts the policy used, never a field value
    response_codes    integer[]   NOT NULL DEFAULT '{}',
    first_seen        timestamptz NOT NULL,
    last_seen         timestamptz NOT NULL,
    status            text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    status_changed_at timestamptz
);

CREATE INDEX IF NOT EXISTS findings_first_seen ON ops.findings (first_seen DESC);
CREATE INDEX IF NOT EXISTS findings_policy ON ops.findings (policy_id);

COMMENT ON TABLE ops.findings IS 'Policy findings with their first detection time and review status';

-- The last evaluation, one row (id = 1): when, on which result run, with which policies (digest).
CREATE TABLE IF NOT EXISTS ops.policy_evaluation (
    id              integer     PRIMARY KEY CHECK (id = 1),
    run_at          timestamptz NOT NULL,
    result_run_id   text,
    policies_digest text        NOT NULL,
    findings        integer     NOT NULL
);

COMMENT ON TABLE ops.policy_evaluation IS 'Last policy evaluation; GET /findings evaluates again when it is out of date';
