"""Run the bundled, read-only Akto templates against an operator-registered local QA service.

The 185 titles in the UI are a reference catalog, not executable templates. This
runner deliberately accepts only the bundled templates the adapter can interpret.
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from psycopg.types.json import Jsonb
from pydantic import Field, StringConstraints

from sade_backend import db
from sade_backend.problems import ProblemException
from sade_backend.services import akto_adapter, red_checks

MAX_REQUESTS = 32
MAX_SECONDS = 8
MAX_BODY = 32 * 1024
RUNS_PER_MINUTE = 12
STALE_AGE = timedelta(minutes=2)


class AktoRunInput(red_checks.StrictModel):
    environment_id: red_checks.Identifier
    api_id: red_checks.Identifier
    role_id: red_checks.Identifier
    template_id: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,100}$")]
    request_id: UUID | None = None


TEMPLATES = {t.id: t for t in akto_adapter.load()}
BODY_PROBES = {"DJANGO_DEFAULT_HOMEPAGE_ENABLED", "NGINX_STATUS_VISIBLE", "RAILS_DEBUG_MODE_ENABLED"}


def _paths(template):
    # Static inventory analysis cannot judge body-only probes. A live QA response can.
    return ["/"] if template.id == "DJANGO_DEFAULT_HOMEPAGE_ENABLED" else template.paths


def unsupported_reason(template) -> str | None:
    if template.id in BODY_PROBES and template.unsupported in {
            "the verdict depends only on the response body or headers",
            "no probed path SADE can observe (site root, another host, or a variable)"}:
        return None
    if template.unsupported:
        return template.unsupported
    if any("follow_redirect" in step for req in (template.doc.get("execute") or {}).get("requests") or []
           for step in req.get("req") or [] if isinstance(step, dict)):
        return "redirect-following is not enabled for local QA checks"
    return None


def catalog() -> dict:
    return {"templates": [
        {"id": t.id, "name": str(t.info.get("name") or t.id), "kind": t.kind,
         "category": str((t.info.get("category") or {}).get("displayName") or "Other"),
         "executable": unsupported_reason(t) is None, "reason": unsupported_reason(t),
         "requests": len(_paths(t)) if t.kind == "path_probe" else 1}
        for t in TEMPLATES.values()
    ]}


def _select(items, identifier):
    for item in items:
        if item.id == identifier:
            return item
    raise ProblemException(422, "Select a registered QA environment, API and role.")


def _role(api, role_id):
    return _select([role for scenario in api.scenarios for role in scenario.roles], role_id)


def _credential(env, role):
    # Keep the same credential rules as the existing QA contract. Never return a token.
    import os
    import re

    if env.id == red_checks.DEMO_ID and role.id != "guest":
        return red_checks.demo_token(role.id)
    if role.token_env:
        token = os.environ.get(role.token_env)
        if token and re.fullmatch(r"[!-~]{1,8192}", token):
            return token
    if role.access == "login_required":
        return None
    raise ProblemException(422, "A QA credential is required for this role.")


def _read(client: httpx.Client, url: str, headers: dict, deadline: float) -> dict | None:
    if time.monotonic() >= deadline:
        return None
    try:
        with client.stream("GET", url, headers=headers,
                           timeout=min(4, max(0.01, deadline - time.monotonic()))) as response:
            # A redirect is evidence, but it is never followed to another host.
            record = {"method": "GET", "url": urlsplit(url).path, "response_code": response.status_code,
                      "response_headers": dict(response.headers)}
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                return None
            body = bytearray()
            for chunk in response.iter_raw():
                if len(body) + len(chunk) > MAX_BODY or time.monotonic() >= deadline:
                    return None
                body.extend(chunk)
            record["response_payload"] = body.decode("utf-8", errors="replace")
            return record
    except httpx.HTTPError:
        return None


def _selection(template, record):
    # Akto's `extract: urlVar` binds the source URL; it is not a predicate.
    filters = dict(template.doc.get("api_selection_filters") or {})
    if isinstance(filters.get("url"), dict):
        url_filter = {k: v for k, v in filters["url"].items() if k != "extract"}
        if url_filter:
            filters["url"] = url_filter
        else:
            filters.pop("url")
    return akto_adapter.evaluate(filters, record)


def execute(env, api, role, template) -> dict:
    """Return only evidence metadata; response bodies and authentication stay private."""
    if reason := unsupported_reason(template):
        raise ProblemException(422, f"Template cannot execute: {reason}")
    if template.kind == "path_probe" and len(_paths(template)) > MAX_REQUESTS:
        raise ProblemException(422, "Template exceeds the per-run request limit.")
    token = _credential(env, role)
    headers = {"Accept": "*/*", "Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = "Bearer " + token
    deadline = time.monotonic() + MAX_SECONDS
    with httpx.Client(timeout=4, follow_redirects=False, trust_env=False) as client:
        base = _read(client, env.origin + api.request_path, headers, deadline)
        if base is None:
            return {"verdict": "inconclusive", "observation": "Base API did not return a complete response.",
                    "requests": [], "checked": 1}
        selected = _selection(template, base)
        if selected is not True:
            return {"verdict": "not_applicable" if selected is False else "inconclusive",
                    "observation": "The template selection did not match the base response." if selected is False
                    else "The base response lacks data required by the template selection.",
                    "requests": [], "checked": 1}
        paths = _paths(template) if template.kind == "path_probe" else [api.request_path]
        checks = []
        incomplete = False
        for path in paths:
            # Template paths are derived from local, bundled YAML, never supplied by a caller.
            # Reject ambiguous URL forms and traversal before HTTPX can normalize them.
            if (not path.startswith("/") or path.startswith("//") or "?" in path or "#" in path
                    or any(part in (".", "..") for part in path.split("/"))):
                raise ProblemException(422, "Template contains an unsafe probe path.")
            request_path = (api.request_path if template.kind == "passive" else
                            path if path in template.absolute_paths or template.id == "DJANGO_DEFAULT_HOMEPAGE_ENABLED"
                            else api.request_path.rstrip("/") + path)
            record = base if template.kind == "passive" else _read(client, env.origin + request_path, headers, deadline)
            if record is None:
                incomplete = True
                checks.append({"path": request_path, "status_code": None, "outcome": "inconclusive"})
                if time.monotonic() >= deadline:
                    break
                continue
            matched = akto_adapter.evaluate(template.doc.get("validate"), record)
            checks.append({"path": request_path, "status_code": record["response_code"],
                           "outcome": "fail" if matched is True else "pass" if matched is False else "inconclusive"})
            incomplete |= matched is None
            if template.kind == "passive":
                break
        if len(checks) < len(paths):
            incomplete = True
        verdict = "fail" if any(c["outcome"] == "fail" for c in checks) else (
            "inconclusive" if incomplete else "pass")
        return {"verdict": verdict, "observation": "Template validation matched." if verdict == "fail"
                else "Some responses could not be evaluated." if incomplete else "Template validation did not match.",
                "requests": checks, "checked": 1 if template.kind == "passive" else 1 + len(checks)}


def _stored(row: dict, cutoff: datetime):
    if row["result"] is not None:
        return row["result"]
    if row["created_at"] < cutoff:
        return {**row["selection"], "verdict": "inconclusive", "observation": "Run interrupted.",
                "requests": [], "checked": 0, "checked_at": row["created_at"].isoformat()}
    raise ProblemException(409, "This run is still in progress.")


def get_run(run_id: UUID):
    with db.connection() as conn:
        row = conn.execute("SELECT selection, result, created_at FROM ops.akto_dast_run WHERE id=%s", (run_id,)).fetchone()
    if row is None:
        raise ProblemException(404, "Run not found.")
    return _stored(row, datetime.now(timezone.utc) - STALE_AGE)


def list_runs(limit: int = 20):
    cutoff = datetime.now(timezone.utc) - STALE_AGE
    with db.connection() as conn:
        rows = conn.execute("SELECT selection, result, created_at FROM ops.akto_dast_run "
                            "WHERE result IS NOT NULL OR created_at < %s ORDER BY created_at DESC, id DESC LIMIT %s",
                            (cutoff, limit)).fetchall()
    return {"items": [_stored(row, cutoff) for row in rows]}


def run(body: AktoRunInput):
    env = _select(red_checks.environments(), body.environment_id)
    api = _select(env.apis, body.api_id)
    role = _role(api, body.role_id)
    template = TEMPLATES.get(body.template_id)
    if template is None or unsupported_reason(template):
        raise ProblemException(422, "Select an executable bundled template.")
    if template.kind == "path_probe" and len(_paths(template)) > MAX_REQUESTS:
        raise ProblemException(422, "Template exceeds the per-run request limit.")
    _credential(env, role)  # Refuse missing credentials before reserving a run.
    run_id = body.request_id or uuid4()
    selection = {**body.model_dump(exclude={"request_id"}), "id": str(run_id),
                 "template_name": str(template.info.get("name") or template.id), "kind": template.kind,
                 "environment": env.label, "service": api.service, "path": api.path, "role": role.label}
    with db.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('sade.akto-dast.admission'))")
        inserted = conn.execute("INSERT INTO ops.akto_dast_run(id, selection) VALUES (%s,%s) "
                                "ON CONFLICT DO NOTHING RETURNING id", (run_id, Jsonb(selection))).fetchone()
        if inserted:
            usage = conn.execute("SELECT count(*) FILTER (WHERE created_at >= now() - interval '1 minute') AS recent, "
                                 "count(*) FILTER (WHERE result IS NULL) AS active FROM ops.akto_dast_run "
                                 "WHERE selection->>'environment_id' = %s AND created_at >= now() - %s",
                                 (env.id, STALE_AGE)).fetchone()
            if usage["active"] > 1 or usage["recent"] > RUNS_PER_MINUTE:
                raise ProblemException(429, "Only one active run and 12 runs per minute are allowed per environment.")
    if not inserted:
        previous = get_run(run_id)
        if any(previous[key] != value for key, value in selection.items()):
            raise ProblemException(409, "Run ID already belongs to another selection.")
        return previous
    result = {**selection, **execute(env, api, role, template), "checked_at": datetime.now(timezone.utc).isoformat()}
    with db.connection() as conn:
        conn.execute("UPDATE ops.akto_dast_run SET result=%s WHERE id=%s", (Jsonb(result), run_id))
    return result
