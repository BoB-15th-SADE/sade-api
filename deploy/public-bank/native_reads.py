"""Public GET policy over the product's native routers and isolated demo databases."""
import re
from uuid import UUID
from functools import lru_cache

from fastapi import Depends, HTTPException, Query
from starlette.responses import Response
from sade_backend import db
from sade_backend.main import app as product
from sade_backend.services import ai_assessments, ai_providers, framework_checks


READS = re.compile(
    r"/api/(?:health|logs/(?:fields|mapping|status|preview|unknown-services|service-name-rules|csv/uploads|lines/mapping|stream/(?:syslog|kafka))"
    r"|v1/(?:health|status|overview/(?:assets|policy-summary|top-apis|traffic-by-scope)|calls/timeline"
    r"|apis(?:/[A-Za-z0-9_-]+(?:/impact)?)?|services|flow(?:/(?:explore|client-ips|table-reach|data-flows))?"
    r"|assessments|framework-checks|assessment-evidence/availability|ai/config"
    r"|settings(?:/scope/defaults)?|rules/sensitive(?:/applied)?|policies(?:/checks)?|findings"
    r"|sensitive/(?:types|analyses|catalog)(?:/[A-Za-z0-9_-]+)?"
    r"|sources/code(?:/auth|/inventories|/[a-f0-9-]+/repos|/scans(?:/[A-Za-z0-9_-]+"
    r"(?:/artifacts/(?:code_inventory|code_flow|code_evidence|openapi/[\w.-]+))?)?)?"
    r"|specs(?:/[a-f0-9-]+(?:/converted)?)?|inputs/log/(?:inventory|flow)))"
)


class NativeRead(Response):
    async def __call__(self, scope, receive, send):
        await product(scope, receive, send)


def assessment_context(run, api_ref, check_id):
    """Filter the very same framework results shown in the native Assessment tab."""
    checks = framework_results(run)
    selected = []
    for area in checks["areas"]:
        for item in area["items"]:
            for check in item["checks"]:
                if check_id and check["id"] != check_id:
                    continue
                findings = [f for f in check["findings"] if f["api_ref"] == api_ref] if api_ref else []
                if not check_id and not findings:
                    continue
                selected.append({**{k:check[k] for k in ("id","question","action","reason","status")},
                                 "related_api_findings":findings[:3]})
    return selected


@lru_cache(maxsize=2)
def framework_results(run):
    with db.connection() as conn:
        return framework_checks.evaluate_run(conn, run)


def run_chat_context(run, api_ref, check_id):
    from sade_backend.api import results as routes
    from sade_backend.services import results

    with db.connection() as conn:
        if not conn.execute("SELECT 1 FROM result.run WHERE run_id=%s AND status='done'", (run,)).fetchone():
            raise HTTPException(404, "분석을 찾을 수 없습니다.")
        counts = results.counts(conn, run)
    facts = {"run_id":run, "total":counts["apis"], "priorities":counts["by_priority"]}
    if api_ref:
        api = routes.get_api(Response(), api_ref, run).model_dump(mode="json")
        selected = ai_assessments.evidence_projection([api])[0]
        selected["fields"] = [{"name":f["name"], "direction":f["direction"], "location":f["part"]}
                              for f in api["fields"][:40]]
        flow = routes.get_api_impact(Response(), api_ref, run).model_dump(mode="json")
        selected["flow"] = {k: flow[k][:12] for k in ("upstream","downstream","tables","unresolved_databases")}
        facts["selected_api"] = selected
    if api_ref or check_id:
        facts["framework_checks"] = assessment_context(run, api_ref, check_id)
    return facts


def register(app):
    from sade_backend.api import results as routes
    from sade_backend.models import AssetOverview
    from sade_backend.services import results
    from snapshot import PRIMARY

    # Only these publications belong to the demo bank's onboarding series.
    # The product's normal trend compares identical artifact scopes; these dates add services.
    releases = ("run-public-bank-declarations", "run-public-bank-core", "run-public-bank-retail", PRIMARY)

    @lru_cache(maxsize=len(releases))
    def earlier_points(run_id):
        with db.connection() as conn:
            return conn.execute(
                "SELECT r.run_id,r.finished_at,count(i.api_key) AS apis,"
                " count(*) FILTER (WHERE i.priority_grade IN ('P1','P2')) AS priority_p1_p2,"
                " count(*) FILTER (WHERE i.external='public') AS external_apis,"
                " count(*) FILTER (WHERE i.has_sensitive) AS sensitive_apis"
                " FROM result.run r LEFT JOIN result.inventory i ON i.run_id=r.run_id"
                f" AND {results.LISTED_SQL.replace('payload', 'i.payload')}"
                " WHERE r.status='done' AND r.run_id=ANY(%s)"
                " GROUP BY r.run_id,r.finished_at ORDER BY r.finished_at,r.run_id",
                (list(releases[:releases.index(run_id)]),),
            ).fetchall()

    @app.get("/api/v1/overview/assets", response_model=AssetOverview, dependencies=[Depends(routes._snapshot_query)])
    def bank_assets(response: Response, run_id: routes.RunIdQuery = None):
        overview = routes.asset_overview(response, run_id)
        if overview.run and overview.run.run_id in releases:
            from sade_backend.models import MetricHistoryPoint
            history = [MetricHistoryPoint(**point) for point in earlier_points(overview.run.run_id)]
            overview.metric_history = [*history, overview.metric_history[-1]]
        return overview

    @app.get("/api/logs/service-name-rules")
    def service_name_rules():
        with db.connection() as conn:
            rules = conn.execute("SELECT kind, pattern, service FROM ops.log_service_name_rule ORDER BY position").fetchall()
        return {"rules":rules}

    @app.get("/api/logs/csv/uploads")
    def csv_uploads():
        from sade_backend.services.log_store import UPLOADS_SHOWN
        with db.connection() as conn:
            rows = conn.execute("""SELECT id, file_name, rows_in_file, rows_stored, time_mapped, created_at,
                                   deleted_at, deleted_rows, rows_already_sent, rows_empty, older_than_retention
                                   FROM ops.log_csv_upload ORDER BY created_at DESC, id DESC LIMIT %s""",
                                (UPLOADS_SHOWN,)).fetchall()
            totals = conn.execute("""SELECT count(*) AS files, coalesce(sum(rows_stored),0)::bigint AS rows_stored
                                     FROM ops.log_csv_upload WHERE deleted_at IS NULL""").fetchone()
        return {"uploads":rows, "summary":totals}

    @app.get("/api/logs/mapping")
    def csv_mapping():
        # The standard GET also bootstraps missing tables. The operator already ran all migrations.
        from sade_backend.api.logs import saved_mapping
        from sade_common.db import connect
        with connect() as conn:
            mapping, updated = saved_mapping(conn)
            profiles = conn.execute("""SELECT profile, columns, mapping, file_name, updated_at
                                       FROM ops.log_csv_profile ORDER BY updated_at DESC""").fetchall()
        return {"mapping":mapping, "updated_at":updated,
                "profiles":[dict(profile=p, columns=c, mapping=m, file_name=f, updated_at=u.isoformat())
                            for p,c,m,f,u in profiles]}

    @app.get("/api/v1/sources/code")
    def connections():
        with db.connection() as conn:
            rows = conn.execute("SELECT id, provider, base_url FROM ops.connection ORDER BY id").fetchall()
        return {"items": [dict(source_id=str(row["id"]), provider=row["provider"], base_url=row["base_url"],
                               connected=True, authenticated=False) for row in rows], "next_cursor": None}

    @app.get("/api/v1/sources/code/{source_id}/repos")
    def repositories(source_id: UUID, repo: str | None = Query(None, max_length=256)):
        with db.connection() as conn:
            if not conn.execute("SELECT 1 FROM ops.connection WHERE id=%s",(source_id,)).fetchone():
                raise HTTPException(404)
            rows = conn.execute("""SELECT DISTINCT source_ref->>'repo' AS name, source_ref->>'branch' AS branch
                                FROM staging.code_inventory WHERE source_ref->>'source_id'=%s ORDER BY 1""",
                                (str(source_id),)).fetchall()
        return {"items": [dict(name=row["name"], private=None, default_branch=row["branch"],
                               branches=[row["branch"]], branches_truncated=False) for row in rows
                          if not repo or row["name"]==repo], "next_cursor": None}

    @app.get("/api/v1/ai/config")
    def public_configuration():
        with db.connection() as conn:
            context = ai_assessments.context(conn)
        chat = app.state.chat
        providers = []
        for provider, model in ai_providers.DEFAULTS.items():
            enabled = provider == chat.provider and bool(chat.token)
            providers.append(dict(provider=provider, model=chat.model if provider==chat.provider else model,
                                  region="", state="connected" if enabled else "not_connected", configured=enabled,
                                  has_credentials=enabled, checked_at=None, error_message=None,
                                  credential_source="environment" if enabled else "none",
                                  sdk={"openai":"openai","openai_compatible":"openai","bedrock":"boto3","gemini":"google-genai"}[provider]))
        framework = ai_assessments.FRAMEWORK
        return {"context":{**{k:v for k,v in context.items() if k!="singleton"}, "active_provider":chat.provider},
                "providers":providers, "free_only":ai_providers.free_only(),
                "framework":{**{k:v for k,v in framework.items() if k!="controls"},
                             "control_count":len(framework["controls"]),
                             "controls":[{k:c[k] for k in ("id","title","url")} for c in framework["controls"]]}}

    @app.api_route("/api/{path:path}", methods=["GET","HEAD"])
    async def native_read(path: str):
        if not READS.fullmatch("/api/"+path):
            raise HTTPException(404)
        return NativeRead()
