"""Run the mapper once and write the result tables.

    uv run python -m sade_analysis_worker.mapping [<input folder>] [--logs folder|staging] [--database-url URL]
    uv run python -m sade_analysis_worker.mapping --inventory-id UUID --rule-version HASH
        [--engine-version V] [--upload-id UUID ...] [--database-url URL]

Inputs that exist now (entry.py):
    <input folder>  code and spec files (file names: see files.py). Defaults to SADE_MAPPER_INPUT_DIR.
                    No folder, a missing folder or one without code and spec files: mapped without them
    --logs folder   (default) logs from log_inventory.json, log_flow.json, path_counts.json in the folder
    --logs staging  logs from the newest finished staging.log_inventory row and its log_flow row; none
                    finished: mapped without logs. Split counts from ClickHouse sade.logs
                    (log_analysis/path_counts.py, SADE_CLICKHOUSE_URL)

Selected staging rows (staging.py `map_staged`):
    --inventory-id  the staged code Inventory UUID to map, with --rule-version (the judgment rule hash).
                    Not combined with a folder or --logs

The database URL defaults to SADE_DATABASE_URL. Exit codes: 0 done, 1 failed (a started run row is
left `failed`), 2 bad arguments, 3 no input at all (no run row made).

Example, logs uploaded as CSV and analyzed into staging, code and specs in ./inputs:

    SADE_DATABASE_URL=postgresql://sade:sade-dev@127.0.0.1:5432/sade \
    SADE_CLICKHOUSE_URL=http://127.0.0.1:8123 \
    uv run python -m sade_analysis_worker.mapping ./inputs --logs staging
"""

import argparse
import logging
import os
import sys
from pathlib import Path

from sade_common import db

from .entry import map_available_inputs
from .staging import map_staged

log = logging.getLogger("sade_analysis_worker.mapping")

NO_INPUT = 3


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m sade_analysis_worker.mapping", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path, nargs="?")
    parser.add_argument("--logs", choices=("folder", "staging"))
    parser.add_argument("--inventory-id", help="Explicit staged Inventory UUID; alternative to folder")
    parser.add_argument("--rule-version", help="Exact classification rule snapshot hash for staging inputs")
    parser.add_argument("--engine-version", help="Require this classifier engine version")
    parser.add_argument("--upload-id", action="append", default=[], help="Explicit upload UUID; repeat per service")
    parser.add_argument("--database-url", default=os.environ.get("SADE_DATABASE_URL"))
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error("set SADE_DATABASE_URL or pass --database-url")
    if args.inventory_id:
        if args.folder or args.logs:
            parser.error("--inventory-id is not combined with a folder or --logs")
        if not args.rule_version:
            parser.error("--inventory-id requires --rule-version")
    elif args.rule_version or args.engine_version or args.upload_id:
        parser.error("staging selection options require --inventory-id")
    folder = args.folder or (Path(value) if (value := os.environ.get("SADE_MAPPER_INPUT_DIR")) else None)
    with db.connect(args.database_url) as conn:
        conn.rollback()  # connect() leaves its check query's transaction open
        conn.autocommit = True
        try:
            if args.inventory_id:
                run_id, latest = map_staged(conn, args.inventory_id, args.rule_version,
                                            upload_ids=args.upload_id, engine_version=args.engine_version)
                log.info("run %s done%s", run_id, " (latest)" if latest else " (not latest: a newer run is latest)")
                return 0
            outcome = map_available_inputs(conn, folder, logs=args.logs or "folder")
        except Exception:
            log.exception("mapping failed")
            return 1
    if outcome.run_id is None:
        log.info("no inputs: nothing mapped")
        return NO_INPUT
    used = ", ".join(source for source, ok in outcome.sources.items() if ok)
    state = "latest" if outcome.latest else "not latest: a newer run is latest"
    log.info("run %s done (%s) from %s", outcome.run_id, state, used)
    return 0


if __name__ == "__main__":
    sys.exit(main())
