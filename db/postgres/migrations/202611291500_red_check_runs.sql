-- Reserve a user-initiated check before its single HTTP read. Store only its public evidence summary.
CREATE TABLE ops.red_check_run (
    id uuid PRIMARY KEY,
    selection jsonb NOT NULL,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
