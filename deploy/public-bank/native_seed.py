"""Export synthetic source artifacts and install them only in the dedicated public demo stores."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from uuid import NAMESPACE_URL, uuid5

from evidence import COMPARE, ORGANIZATION, RUN

# Each day's inventory is mapped from the sources onboarded by that date.
ONBOARDING = {
    "2026-11-24": {"access-service"},
    "2026-11-25": {"audit-service"},
    "2026-11-26": {"merchant-service", "lending-service", "settlement-service"},
}
HISTORY = (
    ("run-public-bank-declarations", "2026-11-23T12:00:00Z", ()),
    ("run-public-bank-core", "2026-11-24T12:00:00Z",
     ("customer-service", "account-service", "ledger-service", "transfer-service")),
    ("run-public-bank-retail", "2026-11-25T12:00:00Z",
     ("identity-service", "card-service", "merchant-service", "lending-service", "notification-service")),
)


def uid(*parts):
    return str(uuid5(NAMESPACE_URL, "sade-public-bank/" + "/".join(parts)))


def write_document(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        json.dump(value, stream, ensure_ascii=False, separators=(",", ":"))
        tmp = Path(stream.name)
    tmp.replace(path)


def export(path):
    from data import build
    from snapshot import project
    bundle = build(native=True)
    public = project(bundle)
    write_document(path, bundle["native"])
    write_document(path.with_name("bank.json"), public)
    print(f"Prepared {len(public['records'])} APIs for {RUN}", flush=True)


def stage_service(conn, record, run, stamp, source_id):
    from psycopg.types.json import Jsonb


    service = record["service"]
    bundle = record["bundle"]
    inv = bundle["inventory"]
    commit = inv["repo"]["commit"]
    scan = inv["scan"]["id"]
    job_id = uid(run, service, "scan-job")
    source = {"source_id": source_id, "repo": inv["repo"]["name"], "branch": "main",
              "commit": commit, "scan_id": scan}
    conn.execute("""INSERT INTO ops.jobs
        (id,kind,status,payload,created_by,progress,result_ref,created_at,started_at,finished_at)
        VALUES (%s,'code_scan','done',%s,'platform-engineering',100,%s,%s,%s,%s)""",
        (job_id, Jsonb(source), scan, stamp, stamp, stamp))
    inventory_id = uid(scan, "inventory")
    conn.execute("""INSERT INTO staging.code_inventory
        (id,job_id,source_ref,status,created_at,scan_id,"commit",scan_status,payload)
        VALUES (%s,%s,%s,'scanned',%s,%s,%s,%s,%s)""",
        (inventory_id, job_id, Jsonb(source), stamp, scan, commit, inv["scan"]["status"], Jsonb(inv)))
    flow = bundle["flow"]
    conn.execute("""INSERT INTO staging.code_flow
        (id,parent_id,job_id,source_ref,status,created_at,scan_id,"commit",scan_status,payload)
        VALUES (%s,%s,%s,%s,'scanned',%s,%s,%s,%s,%s)""",
        (uid(scan,"flow"), inventory_id, job_id, Jsonb(source), stamp, scan, commit,
         flow["scan"]["status"], Jsonb(flow)))
    for name, document in bundle["openapi"].items():
        conn.execute("""INSERT INTO staging.openapi_spec
            (id,parent_id,job_id,source_ref,status,created_at,scan_id,"commit",scan_status,payload,source,service)
            VALUES (%s,%s,%s,%s,'scanned',%s,%s,%s,%s,%s,'generated',%s)""",
            (uid(scan,"generated",name), inventory_id, job_id, Jsonb(source), stamp, scan, commit,
             document["x-sade"]["scan"]["status"], Jsonb(document), name))
    spec_id = uid(run, service, "spec")
    original = json.dumps(record["spec"], ensure_ascii=False, indent=2).encode()
    conn.execute("""INSERT INTO staging.openapi_spec
        (id,source_ref,status,created_at,payload,source,service,logical_spec_id,original_bytes,
         original_sha256,original_filename,conversion_status)
        VALUES (%s,%s,'scanned',%s,%s,'upload',%s,%s,%s,%s,%s,'converted')""",
        (spec_id, Jsonb({"service": service, "import_method": "file"}), stamp, Jsonb(record["spec"]),
         service, uid(service,"official-spec"), original, sha256(original).hexdigest(),
         f"{service}.openapi.json"))


def classify_service(conn, record, run):
    from sade_common.tables.code_sensitive import save_result
    inventory_id = uid(record["bundle"]["inventory"]["scan"]["id"], "inventory")
    spec_id = uid(run, record["service"], "spec")
    save_result(conn, inventory_id, record["code_report"], record["rules"], record["code_labels"])
    save_result(conn, spec_id, record["spec_report"], record["rules"], record["spec_labels"],
                target_type="openapi_spec")


def stage_log_snapshot(conn, run, stamp, window, inventory, flow):
    from psycopg.types.json import Jsonb
    log_id = uid(run, "log-inventory")
    source = Jsonb({"window": window})
    conn.execute("""INSERT INTO staging.log_inventory (id,source_ref,status,payload,created_at)
        VALUES (%s,%s,'done',%s,%s)""", (log_id, source, Jsonb(inventory), stamp))
    conn.execute("""INSERT INTO staging.log_flow (id,parent_id,source_ref,status,payload,created_at)
        VALUES (%s,%s,%s,'done',%s,%s)""",
        (uid(run,"log-flow"),log_id,source,Jsonb(flow),stamp))


def stage_logs(conn, native):
    from psycopg.types.json import Jsonb
    window = native["window"]
    columns = ["@timestamp","service.name","trace.id","span.id","parent.id","http.request.method","url.path"]
    profile = "bank-traces"
    conn.execute("""INSERT INTO ops.log_csv_profile (profile,columns,mapping,file_name)
        VALUES (%s,%s,%s,'bank-request-traces.csv')""",
        (profile, Jsonb(columns), Jsonb({key:key for key in columns})))
    count = len(native["events"])
    since, until = (v[:19].replace("T", " ") for v in (window["from"], window["to"]))
    conn.execute("""INSERT INTO ops.log_csv_upload
        (file_name,profile,since,until,rows_in_file,rows_stored,time_mapped,created_at)
        VALUES ('bank-request-traces.csv',%s,%s,%s,%s,%s,true,%s)""",
        (profile,since,until,count,count,window["to"]))


def publish(conn, run_id, stamp, window, rules_version, expected=None):
    from sade_analysis_worker.mapping import build_results
    from sade_analysis_worker.mapping.priority import RULE_VERSION
    from sade_analysis_worker.mapping.staging import read_main
    from sade_analysis_worker.mapping.store import save_results, start_run
    selected = read_main(conn, run_id=run_id)
    address_rows = []
    inventory, flow = build_results(selected.inputs, origin_address_sink=address_rows.append)
    count = len(inventory["sade.apis"])
    if expected is not None and count != expected:
        raise ValueError(f"Unexpected mapped inventory for {run_id}: {count} instead of {expected}")
    start_run(conn,run_id,selected.used,selected.settings_version,window,rule_version=rules_version,
              priority_rule_version=RULE_VERSION)
    conn.execute("UPDATE result.run SET started_at=%s WHERE run_id=%s",(stamp,run_id))
    if not save_results(conn,run_id,inventory,flow,origin_address_rows=address_rows):
        raise RuntimeError(f"Run {run_id} did not become the latest demo analysis")
    conn.execute("UPDATE result.run SET finished_at=%s WHERE run_id=%s",(stamp,run_id))
    print(f"Mapped {run_id}: {count} APIs / {len(flow['nodes'])} nodes / {len(flow['edges'])} edges",flush=True)


def write_traces(native):
    from sade_common import clickhouse
    from data.observations import PARTNER_IP, PUBLIC_IP, MOBILE_GATEWAY, PARTNER_GATEWAY, sample_bodies, masked_body

    # These fixtures have fixed timestamps for reproducible navigation. The demo owns this entire store.
    non_demo = clickhouse.query("SELECT count() AS n FROM logs FINAL WHERE NOT startsWith(content_hash, 'public-bank-')")
    if int(non_demo[0]["n"]):
        raise ValueError("ClickHouse contains non-demo logs")
    definition = clickhouse.query("SELECT create_table_query FROM system.tables WHERE database=currentDatabase() AND name='logs'")[0]
    if re.search(r"\bTTL\b", definition["create_table_query"]):
        clickhouse.execute("ALTER TABLE logs REMOVE TTL")
    events = native["events"]
    spans = {e["span_id"]:e for e in events}
    records = []
    for event in events:
        identity = event["identity"]
        parent = spans.get(event["parent_id"]) or {}
        service = event["service"]
        source_ip = PARTNER_IP if service == PARTNER_GATEWAY or parent.get("service")==PARTNER_GATEWAY else (
            PUBLIC_IP if service == MOBILE_GATEWAY or parent.get("service")==MOBILE_GATEWAY else "10.23.0.11")
        # DB and outbound HTTP spans are emitted by their caller; the destination is not another application.
        outbound = service.endswith(".example") or service == "ledger-db"
        timestamp = event["at"][:19].replace("T"," ")
        row = {"@timestamp":timestamp,"ingested_at":timestamp,
               "service.name": parent["service"] if outbound else service, "trace.id":event["trace_id"],
               "http.request.id":event["trace_id"],"span.id":event["span_id"],"parent.id":event["parent_id"] or "",
               "client.ip":source_ip,"event_id":uid(RUN,event["span_id"]),"log.source":"csv",
               "content_hash":"public-bank-"+sha256(event["span_id"].encode()).hexdigest()}
        if "priority_evidence" in event:
            row["sade.priority_evidence"] = json.dumps(event["priority_evidence"])
        if "access_event" in event:
            row["sade.access_event"] = json.dumps(event["access_event"])
        if identity:
            _, method, template = identity
            row.update({"http.request.method":method,"url.path":re.sub(r"\{[^}]+\}","48261",template),
                        "http.response.status_code":200,"event.category":"web"})
            req,res = sample_bodies(identity)
            row.update({"http.request.body.content":masked_body(req),"http.response.body.content":masked_body(res)})
        if outbound:
            row.update({"destination.address":service, "destination.port":5432 if service=="ledger-db" else 443,
                        "network.direction":"egress","event.category":"database" if service=="ledger-db" else "web"})
        records.append(json.dumps(row,ensure_ascii=False))
    for start in range(0,len(records),500):
        clickhouse.execute("INSERT INTO logs FORMAT JSONEachRow\n"+"\n".join(records[start:start+500]))
    total = clickhouse.query("SELECT count() AS n FROM logs FINAL")[0]["n"]
    if int(total) != len(events):
        raise RuntimeError(f"Expected {len(events)} unique log events, found {total}")


def install(path):
    import psycopg
    from psycopg.types.json import Jsonb
    from sade_common import settings
    if os.getenv("SADE_DEMO_SEED") != "1":
        raise RuntimeError("The operator seed process requires SADE_DEMO_SEED=1")
    with path.open(encoding="utf-8") as stream:
        native = json.load(stream)
    with psycopg.connect(settings.load().database_url) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('public-bank-seed'))")
        runs = {row[0] for row in conn.execute("SELECT run_id FROM result.run")}
        if runs and runs != {RUN, COMPARE, *(run for run, _, _ in HISTORY)}:
            raise RuntimeError("The target contains a different analysis")
        if not runs:
            if conn.execute("""SELECT EXISTS (SELECT 1 FROM staging.code_inventory)
                OR EXISTS (SELECT 1 FROM ops.connection) OR EXISTS (SELECT 1 FROM ops.jobs)""").fetchone()[0]:
                raise RuntimeError("The target already contains source or job data")
            source_id = uid("source-code")
            conn.execute("INSERT INTO ops.connection (id,provider,base_url) VALUES (%s,'github',%s)",
                         (source_id, "https://source.bank.example"))
            conn.execute("INSERT INTO ops.settings(version,payload) VALUES (2,%s)", (Jsonb(native["settings"]),))
            rules_versions = {r["code_report"]["rules_version"] for r in native["services"]}
            rules_versions.update(r["spec_report"]["rules_version"] for r in native["services"])
            if len(rules_versions) != 1:
                raise ValueError("Comparable demo publications must use one classification ruleset")
            rules_version = rules_versions.pop()
            for row in native["comparison"]:
                stage_service(conn,row,COMPARE,"2026-11-23T08:00:00Z",source_id)
                classify_service(conn, row, COMPARE)
            publish(conn,COMPARE,"2026-11-23T08:30:00Z",None,rules_version)
            stage_logs(conn,native)
            from data.catalog import catalogue
            from data.observations import aggregate_events
            records = {r["service"]:r for r in native["services"]}
            operations = catalogue()
            active = set()
            classified = set()
            ready = set()
            for analysis, stamp, services in (*HISTORY, (RUN, "2026-11-26T12:00:00Z", records)):
                incoming = ONBOARDING.get(stamp[:10], records.keys() - set.union(*ONBOARDING.values()))
                for service in sorted(incoming):
                    stage_service(conn, records[service], RUN, stamp, source_id)
                active.update(incoming)
                ready.update(services)
                for service in sorted((ready & active) - classified):
                    classify_service(conn, records[service], RUN)
                    classified.add(service)
                if analysis == RUN:
                    inv, flow = native["log_inventory"], native["log_flow"]
                else:
                    # Preserve the original request/span identities and the whole trace.
                    unavailable = {e["trace_id"] for e in native["events"]
                                   if e["identity"] and e["service"] not in active}
                    events = [e for e in native["events"] if e["trace_id"] not in unavailable]
                    inv, flow, _ = aggregate_events(events, analysis)
                stage_log_snapshot(conn, analysis, stamp, native["window"], inv, flow)
                publish(conn, analysis, stamp, native["window"], rules_version,
                        expected=sum(op.service in active for op in operations))
        # Assign a fictional service maintainer even to spec-only and log-only operations.
        from data.catalog import MAINTAINERS
        for record in native["services"]:
            service = record["service"]
            maintainer = f"@{ORGANIZATION}/{MAINTAINERS[service]}"
            team = f"@{ORGANIZATION}/{service.removesuffix('-service')}-team"
            conn.execute("""INSERT INTO ops.api_owners (api_key, owners, source, updated_at)
                SELECT api_key, ARRAY[%s,%s]::text[], 'manual', '2026-11-26T12:00:00Z'
                FROM result.inventory WHERE run_id=%s AND payload->>'sade.service'=%s
                ON CONFLICT (api_key) DO UPDATE SET owners=EXCLUDED.owners, source=EXCLUDED.source,
                    version=ops.api_owners.version+1, updated_at=EXCLUDED.updated_at
                WHERE cardinality(ops.api_owners.owners)=0""", (team, maintainer, RUN, service))
        # Repeating a partial cross-store install repairs ClickHouse; its merge key is stable.
        write_traces(native)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--export", dest="export_file", type=Path)
    command.add_argument("--install", dest="install_file", type=Path)
    args = parser.parse_args()
    if args.export_file:
        export(args.export_file)
    else:
        install(args.install_file)
