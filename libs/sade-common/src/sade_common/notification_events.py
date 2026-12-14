"""Queue new P1 transitions in the same transaction that publishes the latest run."""

import hashlib

from sade_common import jobs


def enqueue_new_p1(conn, run_id: str) -> list[str]:
    # The publisher holds the latest-run lock. Settings updates take it before this row too.
    config = conn.execute("SELECT enabled, generation FROM ops.notification_settings WHERE singleton FOR UPDATE").fetchone()
    if not config or not config[0]:
        return []
    rows = conn.execute("""SELECT i.api_key FROM result.inventory i
        WHERE i.run_id=%s AND i.priority_grade='P1' AND i.priority_status='evaluated'
        AND NOT EXISTS (
            SELECT 1 FROM result.inventory previous JOIN result.run r ON r.run_id=previous.run_id
            WHERE r.is_latest AND r.run_id<>i.run_id AND previous.api_key=i.api_key
            AND previous.priority_grade='P1')""", (run_id,)).fetchall()
    channels = conn.execute("SELECT channel, generation FROM ops.notification_channels WHERE enabled AND credentials_ciphertext IS NOT NULL").fetchall()
    return [jobs.enqueue(conn, "notification_p1", {"run_id": run_id, "api_key": key, "generation": config[1], "channel": channel, "channel_generation": generation},
                         created_by="analysis-worker", dedupe_key=f"notification-p1:{run_id}:{hashlib.sha256(key.encode()).hexdigest()}:{channel}")
            for (key,) in rows for channel, generation in channels]
