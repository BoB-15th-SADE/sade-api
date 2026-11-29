-- Store metadata and verdicts only; captured response bodies and QA credentials stay out of the database.
CREATE TABLE ops.akto_dast_run (
    id uuid PRIMARY KEY,
    selection jsonb NOT NULL,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
