-- API history (postgres_tables.md 4장 ops.api_history, #87). Safe to run again.
-- One row per api_key that outlives the mapping runs and the log retention: result.inventory is rebuilt by every run,
-- and its usage.first_seen / last_seen cover only the logs still stored. The Mapper upserts here in the transaction
-- that saves a run (mapping/store.save_history): first times only move earlier, last times only move later, and a run
-- that saw no call of the API leaves the call times alone. Rows are never deleted.

CREATE TABLE IF NOT EXISTS ops.api_history (
    api_key         text        PRIMARY KEY,
    service         text        NOT NULL,  -- as of the newest run that had the API
    method          text        NOT NULL,
    path_template   text        NOT NULL,
    first_found_at  timestamptz NOT NULL,  -- start of the first mapping run that had this API (code, spec or log)
    last_found_at   timestamptz NOT NULL,  -- start of the newest mapping run that had it
    first_called_at timestamptz,           -- earliest call seen in logs; null = no call seen yet
    last_called_at  timestamptz,           -- latest call seen in logs; kept after the logs are gone
    last_run_id     text        NOT NULL   -- the newest result.run that had the API (not a foreign key: runs are pruned)
);

CREATE INDEX IF NOT EXISTS api_history_last_called ON ops.api_history (last_called_at);

COMMENT ON TABLE ops.api_history IS 'First and last time each API was found and called, kept across mapping runs and log retention';

-- An existing installation starts from its latest run, once: rows already there are left as they are.
INSERT INTO ops.api_history (api_key, service, method, path_template, first_found_at, last_found_at,
                             first_called_at, last_called_at, last_run_id)
SELECT i.api_key, i.service, i.method, i.path_template, r.started_at, r.started_at,
       CASE WHEN i.calls > 0 THEN NULLIF(i.payload -> 'sade.usage' ->> 'first_seen', '')::timestamptz END,
       CASE WHEN i.calls > 0 THEN NULLIF(i.payload -> 'sade.usage' ->> 'last_seen', '')::timestamptz END,
       r.run_id
FROM result.inventory i
JOIN result.run r ON r.run_id = i.run_id AND r.is_latest
ON CONFLICT (api_key) DO NOTHING;
