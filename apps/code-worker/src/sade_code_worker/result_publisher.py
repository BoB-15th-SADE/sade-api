"""Write validated CodeScan artifacts inside the job's finish transaction."""

import psycopg
from psycopg.types.json import Jsonb

def publish(conn: psycopg.Connection, job: dict, artifacts: dict[str, dict]) -> str:
    inventory = artifacts["code_inventory.json"]
    flow = artifacts["code_flow.json"]
    scan_id = inventory["scan"]["id"]
    commit = inventory["repo"]["commit"]
    source_ref = {"source_id": job["payload"]["source_id"], "repo": job["payload"]["repo"],
                  "branch": job["payload"]["branch"], "commit": commit}
    if job["payload"].get("scan_root"):
        source_ref["scan_root"] = job["payload"]["scan_root"]
    config = inventory["repo"].get("config_source")
    if config:          # the configuration revision this result was read with (A8): another one is another result
        source_ref["config"] = {k: config[k] for k in ("repo", "ref", "commit", "path") if config.get(k) is not None}
    args = (str(job["id"]), Jsonb(source_ref), scan_id, commit)
    inv_id = conn.execute("""INSERT INTO staging.code_inventory
        (job_id,source_ref,status,scan_id,commit,scan_status,payload)
        VALUES (%s,%s,'scanned',%s,%s,%s,%s)
        ON CONFLICT (job_id) DO UPDATE SET source_ref=EXCLUDED.source_ref,
        scan_id=EXCLUDED.scan_id,commit=EXCLUDED.commit,scan_status=EXCLUDED.scan_status,
        payload=EXCLUDED.payload,created_at=now() RETURNING id""",
        (*args, inventory["scan"]["status"], Jsonb(inventory))).fetchone()[0]
    evidence = artifacts.get("code_evidence.json")
    if evidence is not None:
        if evidence["payload"]["scan_id"] != scan_id:
            raise ValueError("Code evidence belongs to a different scan")
        conn.execute("""INSERT INTO staging.code_evidence (inventory_id,payload) VALUES (%s,%s)
            ON CONFLICT (inventory_id) DO UPDATE SET payload=EXCLUDED.payload""", (inv_id, Jsonb(evidence)))
    conn.execute("""INSERT INTO staging.code_flow
        (job_id,source_ref,status,scan_id,commit,scan_status,payload)
        VALUES (%s,%s,'scanned',%s,%s,%s,%s)
        ON CONFLICT (job_id) DO UPDATE SET source_ref=EXCLUDED.source_ref,
        scan_id=EXCLUDED.scan_id,commit=EXCLUDED.commit,scan_status=EXCLUDED.scan_status,
        payload=EXCLUDED.payload,created_at=now()""",
        (*args, flow["scan"]["status"], Jsonb(flow)))
    for name, document in artifacts.items():
        if not name.startswith("OpenAPI/"):
            continue
        service = name[len("OpenAPI/"):-len(".json")]
        conn.execute("""INSERT INTO staging.openapi_spec
            (job_id,source_ref,status,scan_id,commit,scan_status,service,source,payload)
            VALUES (%s,%s,'scanned',%s,%s,%s,%s,'generated',%s)
            ON CONFLICT (job_id,service) WHERE source='generated'
            DO UPDATE SET source_ref=EXCLUDED.source_ref,scan_id=EXCLUDED.scan_id,
            commit=EXCLUDED.commit,scan_status=EXCLUDED.scan_status,
            payload=EXCLUDED.payload,created_at=now()""",
            (*args, document["x-sade"]["scan"]["status"], service, Jsonb(document)))
    return str(inv_id)
