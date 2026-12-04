"""One mapping run from whatever inputs exist now (step 3e). The CLI and the automatic run both call this.

    code, spec  from the input folder (files.py). No folder, or a folder without their files: missing.
                Temporary until code and specs are read from staging (B3).
    log         `logs="staging"`: the newest finished staging pair (staging_logs.py). None finished: missing.
                `logs="folder"`: the log files in the folder.

Missing sources are not guessed: the build rules already give "unknown" for what needs them
(mapping_rules.md: status `unknown`, auth `unknown`, log-only sensitive `value_unavailable`,
`usage.reason = no_logs_for_service`, exposure `unknown`, `gateway_bypass` null).
With no source at all no run row is made.
"""

import dataclasses
import logging
from dataclasses import dataclass
from pathlib import Path

import psycopg
from sade_common import sensitive

from .build import build_results
from .files import read_folder
from .ip_spool import OriginAddressSpool
from .model import CountCallsByPath, Json, MappingRetryableError
from .priority import RULE_VERSION
from .staging_logs import read_staging_logs
from .store import new_run_id, read_data_types, read_settings, run_mapping

log = logging.getLogger("sade_analysis_worker.mapping")

SOURCES = ("code", "spec", "log")


@dataclass(frozen=True)
class MappingOutcome:
    run_id: str | None  # None: no input at all, no run row
    latest: bool  # the run took over as the latest result
    sources: dict[str, bool]  # {"code", "spec", "log"}: used in this run


def map_available_inputs(
    conn: psycopg.Connection,
    folder: Path | None,
    *,
    logs: str,
    count_calls: CountCallsByPath | None = None,
    run_id: str | None = None,
) -> MappingOutcome:
    """Maps the inputs that exist into the result tables. `conn` must be in autocommit mode.

    `result.run.inputs` has every source: what was read, or null when it was missing.
    `count_calls` replaces the ClickHouse query when logs come from staging (tests).
    Raises LogInputError when the newest finished log rows do not pair (no run row), and re-raises
    build or save errors after marking the run `failed`.
    """
    if logs not in ("folder", "staging"):
        raise ValueError(f"logs must be folder or staging, not {logs!r}")
    run_id = run_id or new_run_id()
    settings, settings_version = read_settings(conn)
    loaded = read_folder(folder, run_id, settings, logs=logs == "folder")
    data_types, _ = read_data_types(conn)
    inputs = dataclasses.replace(loaded.inputs, settings_version=settings_version,
                                 data_impacts=sensitive.impact_overrides(data_types), data_types=data_types)
    counts, used, window = loaded.count_calls_by_path, dict(loaded.used), loaded.log_window
    if logs == "staging":
        staging = read_staging_logs(conn)
        if staging is not None:
            inputs = dataclasses.replace(inputs, log_inventory=staging.log_inventory, log_flow=staging.log_flow,
                log_input_ref="staging.log_inventory:" + staging.used["id"])
            used["log"] = staging.used
            window = staging.log_inventory.get("sade.window")
            if count_calls is None:
                from sade_analysis_worker.log_analysis.path_counts import count_calls_by_path as count_calls
            counts = count_calls

    sources = {source: source in used for source in SOURCES}
    if not any(sources.values()):
        log.info("no inputs: no code or spec files%s, no logs; no run made", f" in {folder}" if folder else "")
        return MappingOutcome(None, False, sources)
    missing = [source for source in SOURCES if not sources[source]]
    if missing:
        log.info("mapping without %s", ", ".join(missing))
    record: Json = {source: used.get(source) for source in SOURCES}

    def unchanged(tx):
        current_settings, current_version = read_settings(tx)
        current = read_folder(folder, run_id, settings, logs=logs == "folder")
        current_used = dict(current.used)
        if logs == "staging":
            current_log = read_staging_logs(tx)
            if current_log is not None:
                current_used["log"] = current_log.used
        if (current_settings != settings or current_version != settings_version or current_used != used
                or read_data_types(tx)[0] != data_types):
            raise MappingRetryableError("Folder/log/settings inputs changed during mapping")

    with OriginAddressSpool() as addresses:
        latest = run_mapping(conn, run_id, record, settings_version, window,
            lambda: build_results(inputs, counts, origin_address_sink=addresses),
            priority_rule_version=RULE_VERSION, before_save=unchanged, origin_address_rows=addresses)
    return MappingOutcome(run_id, latest, sources)
