"""Explicit PostgreSQL code/spec input selection. No log or ClickHouse access."""
from dataclasses import dataclass

from sade_common import sensitive as sensitive_types
from sade_common.tables.code_sensitive import JUDGMENT_FINGERPRINT_SQL, digest, lock_judgment, read_bundle

from .build import build_results
from .ip_spool import OriginAddressSpool
from .model import MappingInputs, MappingRetryableError, SpecUpload
from .priority import RULE_VERSION
from .store import new_run_id, read_data_types, read_settings, run_mapping


@dataclass(frozen=True)
class StagedInputs:
    inputs: MappingInputs
    used: dict
    settings_version: int | None


def _judgment(conn, target_type, parent_id, rule_version, engine_version, input_digest, *, lock):
    if lock:
        lock_judgment(conn, target_type, parent_id, rule_version, shared=True)
    row = conn.execute(
        "SELECT id,status,payload,jsonb_build_object('report',(analysis->'report')-'fields',"
        "'rules',analysis->'rules')," + JUDGMENT_FINGERPRINT_SQL + " FROM staging.sensitive_result "
        "WHERE target_type=%s AND parent_id=%s AND rule_version=%s"
        + (" FOR SHARE" if lock else ""), (target_type, parent_id, rule_version)).fetchone()
    if row is None:
        return None, {"status": "not_analyzed"}, None
    result_id, status, payload, analysis, fingerprint = row
    provenance = {"id": str(result_id), "sha256": digest([status, fingerprint])}
    report = analysis.get("report") or {}
    if status != "done" or report.get("status") == "failed":
        return None, {"status": "failed", "result_id": str(result_id)}, provenance
    if report.get("rules_version") != rule_version or digest(analysis.get("rules")) != rule_version:
        raise ValueError("Stored judgment rules snapshot is inconsistent")
    if report.get("input_sha256") and report["input_sha256"] != input_digest:
        raise ValueError("Stored judgment describes different original inputs")
    engine = report.get("engine_version")
    if engine_version is not None and engine != engine_version:
        return None, {"status": "not_analyzed", "reason": "engine_version_mismatch"}, provenance
    coverage = report.get("coverage")
    quality = dict(coverage) if coverage and report.get("input_sha256") else {
        "status": "partial" if report.get("status") == "partial" else "unknown"}
    if "classified_apis" in quality:
        # The classifier's own per-API record: every declared field of the API read and classified. classified_apis
        # also drops an API for any scan-wide issue; mapping/classified.py reads this list with the API's own issues.
        quality["apis_fully_read"] = sorted(item["inventory_at"] for item in report.get("api_coverage") or []
                                            if item.get("processed") and not item.get("unresolved_declarations"))
    quality.update(result_id=str(result_id), engine_version=engine, rule_version=rule_version)
    return payload, quality, provenance


def read_staged(conn, inventory_id, rule_version, *, run_id, upload_ids=(), engine_version=None, lock=False):
    """The caller selects a repository/scan via its Inventory UUID and a rule hash.

    Never independently choose latest Flow/spec or a judgment from another rule.
    Missing/failed judgments remain unclassified; raw fields are still mappable.
    """
    bundle = read_bundle(conn, inventory_id, lock=lock)
    scan_id = bundle["inventory"]["scan"]["id"]
    row = conn.execute("SELECT source_ref FROM staging.code_inventory WHERE id=%s", (inventory_id,)).fetchone()
    sensitive, quality, judgment = _judgment(conn, "code_inventory", inventory_id, rule_version, engine_version,
                                            digest(bundle), lock=lock)
    flow_id = conn.execute("SELECT id FROM staging.code_flow WHERE scan_id=%s", (scan_id,)).fetchone()[0]
    spec_ids = {service: str(identifier) for identifier, service in conn.execute(
        "SELECT id,service FROM staging.openapi_spec WHERE source='generated' AND scan_id=%s ORDER BY service", (scan_id,))}
    used = {"code": {"id": str(inventory_id), "scan_id": scan_id, "source_ref": row[0],
                     "flow_id": str(flow_id), "generated_spec_ids": spec_ids,
                     "sha256": digest(bundle), "judgment": judgment},
            "rule_version": rule_version, "engine_version": engine_version, "uploads": []}
    uploads, services = [], set()
    for identifier in sorted(set(map(str, upload_ids))):
        row = conn.execute("SELECT service,payload FROM staging.openapi_spec WHERE id=%s AND source='upload' "
                           "AND (conversion_status IS NULL OR conversion_status='converted')"
                           + (" FOR SHARE" if lock else ""), (identifier,)).fetchone()
        if row is None:
            raise KeyError(identifier)
        service, document = row
        if not service or service in services:
            raise ValueError("Choose exactly one uploaded specification per service")
        services.add(service)
        labels, completeness, result = _judgment(conn, "openapi_spec", identifier, rule_version, engine_version,
                                                digest(document), lock=lock)
        uploads.append(SpecUpload(service, document, labels, completeness, "staging.openapi_spec:" + identifier))
        used["uploads"].append({"id": identifier, "sha256": digest(document), "judgment": result})
    settings, version = read_settings(conn)
    data_types, rules_version = read_data_types(conn)
    impacts = sensitive_types.impact_overrides(data_types)
    used["data_impacts"] = {"rules_version": rules_version, "impacts": impacts}
    return StagedInputs(MappingInputs(run_id, code_inventory=bundle["inventory"], code_flow=bundle["flow"],
        generated_specs=tuple(bundle["openapi"][k] for k in sorted(bundle["openapi"])), code_sensitive=sensitive,
        spec_uploads=tuple(uploads), settings=settings, settings_version=version, data_impacts=impacts, data_types=data_types, code_analysis=quality,
        code_input_ref="staging.code_inventory:" + str(inventory_id), code_flow_input_ref="staging.code_flow:" + str(flow_id)), used, version)


def mapping_stale(conn, run_id):
    row = conn.execute("SELECT inputs,settings_version,priority_rule_version FROM result.run WHERE run_id=%s", (run_id,)).fetchone()
    if row is None:
        raise KeyError(run_id)
    used, version, priority_version = row
    if priority_version != RULE_VERSION:
        return True
    if used.get("selection") == "main":
        current = read_main(conn, run_id=run_id)
        return current.used != used or str(current.settings_version) != str(version)
    if not used.get("code", {}).get("id") or not used.get("rule_version"):
        return True  # Legacy file runs do not prove staging provenance.
    try:
        current = read_staged(conn, used["code"]["id"], used["rule_version"], run_id=run_id,
                              upload_ids=[u["id"] for u in used.get("uploads", [])],
                              engine_version=used.get("engine_version"))
    except (KeyError, ValueError):
        return True
    return current.used != used or str(current.settings_version) != str(version)


def map_staged(conn, inventory_id, rule_version, *, upload_ids=(), engine_version=None, run_id=None):
    """Map selected staging rows and save PostgreSQL result tables atomically.

    Requires an autocommit connection, as does the existing folder entry point.
    Recheck all input fingerprints before publishing; a mid-build reanalysis
    fails the run and leaves result.latest unchanged.
    """
    if not conn.autocommit:
        raise ValueError("map_staged requires an autocommit connection")
    run_id = run_id or new_run_id()
    upload_ids = tuple(upload_ids)
    with conn.transaction():
        loaded = read_staged(conn, inventory_id, rule_version, run_id=run_id,
                             upload_ids=upload_ids, engine_version=engine_version, lock=True)

    def unchanged(tx):
        current = read_staged(tx, inventory_id, rule_version, run_id=run_id,
                              upload_ids=upload_ids, engine_version=engine_version, lock=True)
        if current.used != loaded.used or current.settings_version != loaded.settings_version:
            raise MappingRetryableError("Staged inputs changed during mapping; retry with current evidence")

    with OriginAddressSpool() as addresses:
        latest = run_mapping(conn, run_id, loaded.used, loaded.settings_version, None,
            lambda: build_results(loaded.inputs, origin_address_sink=addresses), rule_version=rule_version,
            priority_rule_version=RULE_VERSION, before_save=unchanged, origin_address_rows=addresses)
    return run_id, latest


def _current_judgment(conn, kind, identifier, input_digest, *, lock):
    job = None
    if kind in {"code_inventory", "openapi_spec"}:
        job = conn.execute("SELECT id,status,payload FROM ops.jobs WHERE kind='sensitive_classify' "
            "AND payload->>'target_type'=%s AND payload->>'target_id'=%s "
            "ORDER BY created_at DESC,id DESC LIMIT 1", (kind, str(identifier))).fetchone()
    rule = (job[2].get("rules_version") if job else None)
    if rule is None:
        row = conn.execute("SELECT rule_version FROM staging.sensitive_result WHERE target_type=%s "
            "AND parent_id=%s ORDER BY (analysis->'execution'->>'requested_at') DESC NULLS LAST,created_at DESC,id DESC LIMIT 1",
            (kind, identifier)).fetchone()
        rule = row[0] if row else None
    labels, quality, judgment = _judgment(conn, kind, identifier, rule, None, input_digest, lock=lock) if rule else (
        None, {"status": "not_analyzed"}, None)
    execution = None
    if job:
        execution = {"id": str(job[0]), "status": job[1], "rule_version": rule}
        state = {"queued": "pending", "running": "running", "failed": "failed"}.get(job[1])
        if state:
            quality = {**quality, "status": state, "job_id": str(job[0])}
    return labels, quality, {"rule_version": rule, "judgment": judgment, "classification": execution}


def read_main(conn, *, run_id, lock=False):
    """Latest successful scan per repository scope, all uploads, and one coherent log pair.

    Scan request time (not completion time) orders rescans. Equal ambiguous
    request times fail closed instead of choosing a random UUID winner.
    """
    from sade_common import mapping_jobs
    if lock:
        mapping_jobs.lock_inputs(conn)
        # Protect new-row phantoms from upload/settings/log writers too. No JSON
        # copies or new relation between the original three tables is needed.
        conn.execute("LOCK TABLE staging.code_inventory,staging.code_flow,staging.openapi_spec,"
            "staging.log_inventory,staging.log_flow,staging.sensitive_result,ops.settings IN SHARE MODE")
    selected = mapping_jobs.selected_scans(conn)
    used = {"selection": "main", "codes": [], "uploads": [], "log": None}
    codes = []
    for scope, identifier, source in selected:
        bundle = read_bundle(conn, identifier, lock=lock)
        sha = digest(bundle)
        labels, quality, judgment = _current_judgment(conn, "code_inventory", identifier, sha, lock=lock)
        flow_id = conn.execute("SELECT id FROM staging.code_flow WHERE scan_id=%s", (bundle["inventory"]["scan"]["id"],)).fetchone()[0]
        spec_ids = {service: str(i) for i, service in conn.execute("SELECT id,service FROM staging.openapi_spec "
            "WHERE source='generated' AND scan_id=%s ORDER BY service", (bundle["inventory"]["scan"]["id"],))}
        used["codes"].append({"id": str(identifier), "source_ref": source, "scan_id": bundle["inventory"]["scan"]["id"],
            "sha256": sha, "flow_id": str(flow_id), "generated_spec_ids": spec_ids,
            "engine_version": quality.get("engine_version"), **judgment})
        codes.append(MappingInputs(run_id, code_inventory=bundle["inventory"], code_flow=bundle["flow"],
            generated_specs=tuple(bundle["openapi"][s] for s in sorted(bundle["openapi"])),
            code_sensitive=labels, code_analysis=quality, code_input_ref="staging.code_inventory:" + str(identifier),
            code_flow_input_ref="staging.code_flow:" + str(flow_id)))
    settings, version = read_settings(conn)
    # Keep the current representative first for legacy fields, and the explicitly
    # pinned uploads for other deployment environments of the same service.
    prefix = "staging.openapi_spec:"
    pinned = [(scope["service"], scope["official_spec_ref"][len(prefix):])
              for scope in settings.get("deployment_scopes") or []
              if (scope.get("official_spec_ref") or "").startswith(prefix)]
    uploads = []
    for identifier, service, document in conn.execute("""
        WITH eligible AS (
            SELECT id,service,created_at FROM staging.openapi_spec
            WHERE source='upload' AND status='scanned' AND (conversion_status IS NULL OR conversion_status='converted')
        ), latest AS (
            SELECT DISTINCT ON (service) id FROM eligible ORDER BY service,created_at DESC,id DESC
        ), pinned AS (
            SELECT id FROM eligible WHERE (service,id::text) IN (SELECT * FROM unnest(%s::text[], %s::text[]))
        ) SELECT id,service,payload FROM staging.openapi_spec WHERE id IN (SELECT id FROM latest UNION SELECT id FROM pinned)
          ORDER BY service,created_at DESC,id DESC""", ([s for s, _ in pinned], [i for _, i in pinned])):
        if not service:
            raise ValueError("Uploaded specification has no service identity")
        sha = digest(document)
        labels, quality, judgment = _current_judgment(conn, "openapi_spec", identifier, sha, lock=lock)
        uploads.append(SpecUpload(service, document, labels, quality, "staging.openapi_spec:" + str(identifier)))
        used["uploads"].append({"id": str(identifier), "service": service, "sha256": sha,
            "engine_version": quality.get("engine_version"), **judgment})
    log_inventory = log_flow = None
    log = conn.execute("SELECT i.id,i.payload,f.id,f.payload FROM staging.log_inventory i "
        "JOIN staging.log_flow f ON f.parent_id=i.id AND f.status='done' WHERE i.status='done' "
        "ORDER BY i.created_at DESC,i.id DESC,f.created_at DESC,f.id DESC LIMIT 1").fetchone()
    if log:
        identifier, log_inventory, flow_id, log_flow = log
        if log_inventory.get("sade.job_id") != log_flow.get("sade.job_id") or log_inventory.get("sade.window") != log_flow.get("sade.window"):
            raise ValueError("Log inventory and flow describe different inputs")
        used["log"] = {"id": str(identifier), "flow_id": str(flow_id), "sha256": digest([log_inventory, log_flow])}
    used["settings"] = {"version": version, "sha256": digest(settings)}
    data_types, rules_version = read_data_types(conn)
    impacts = sensitive_types.impact_overrides(data_types)
    used["data_impacts"] = {"rules_version": rules_version, "impacts": impacts}
    scope = {"codes": [{k: v for k, v in c.items() if k not in {"judgment", "classification", "rule_version", "engine_version"}} for c in used["codes"]],
        "uploads": [{k: v for k, v in u.items() if k not in {"judgment", "classification", "rule_version", "engine_version"}} for u in used["uploads"]],
        "log": used["log"], "settings": used["settings"]}
    if impacts:  # left out when none, so runs from before impacts keep their scope
        scope["data_impacts"] = impacts
    used["input_scope"] = digest(scope)
    return StagedInputs(MappingInputs(run_id, code_bundles=tuple(codes), spec_uploads=tuple(uploads),
        log_inventory=log_inventory, log_flow=log_flow, settings=settings, settings_version=version, data_impacts=impacts, data_types=data_types,
        log_input_ref="staging.log_inventory:" + str(log[0]) if log else None), used, version)
