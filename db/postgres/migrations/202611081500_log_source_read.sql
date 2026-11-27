-- Kafka consumer groups that stored rows, and what they read. A new period reads the topic again with a new group;
-- a message an earlier group already stored is dropped (log_mapping._read_before_lines), so it is stored once.
-- Not removed with the connection, so connecting again does not store the same messages twice.
CREATE TABLE IF NOT EXISTS ops.log_source_read (
    source            text NOT NULL,
    group_id          text NOT NULL,
    bootstrap_servers jsonb NOT NULL,
    -- the group's period in epoch ms (null: open side)
    period_from       bigint,
    period_until      bigint,
    -- {topic: {partition: offset}}: where the group started reading, and where it stopped (null while it runs)
    started           jsonb NOT NULL DEFAULT '{}',
    committed         jsonb,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, group_id)
);
