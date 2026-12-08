"""Issue and reason text of the FastAPI and Rust analyzers never carries a secret (review of #165, third round): every
issue goes through one cleaning step (ir/sanitize.clean_analysis) at the analyzers' exit. A repository with synthetic
secrets in the places an issue quotes code (an unread dependency, decorator, middleware or route class, a request
whose URL is not known, a Rust call) is scanned whole, and no issue of any output carries them."""

import json

import pytest

from .pyrs_fixtures import FLOWS, snapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.ir.sanitize import safe_issue

MARK = "S3CR3T"
SECRETS = {
    "api-a/app/guarded.py": f'''from fastapi import APIRouter, Depends, Request
from fastapi.routing import APIRoute
from authlib_x import make_guard, Checker, signed, SignedRoute, build_url, header_check

router = APIRouter(dependencies=make_guard("{MARK}-dep-list-0123"))
other = APIRouter(route_class=SignedRoute("{MARK}-route-class"))


@router.get("/a")
def a(user=Depends(Checker("{MARK}-checker", key="{MARK}-kw"))):
    return user


@other.get("/b")
@signed("{MARK}-decorator", 'k-{MARK}-single')
async def b(request: Request):
    tok = request.headers.get("{MARK}-header-name")
    return await header_check(tok, "{MARK}-handed")


@router.get("/c")
async def c():
    import httpx
    async with httpx.AsyncClient() as client:
        return await client.get(build_url("{MARK}-url-arg", token="{MARK}-tok"))
''',
    "api-a/app/main.py": f'''from fastapi import FastAPI
from authlib_x import TokenMiddleware

from app.routers import orders
from app import guarded

app = FastAPI()
app.add_middleware(TokenMiddleware, "{MARK}-positional", secret="{MARK}-middleware")
app.include_router(orders.router, prefix="/orders")
app.include_router(guarded.router)
app.include_router(guarded.other)
''',
    "agent/src/extra.rs": f'''pub async fn extra(client: &reqwest::Client) -> Result<(), reqwest::Error> {{
    client.get(sign("{MARK}-rust-arg", "/x")).send().await?;
    client.post(url_for(Key::new("{MARK}-rust-key"))).send().await?;
    Ok(())
}}
''',
}


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv("SADE_LANG_PYTHON", "1")
    monkeypatch.setenv("SADE_LANG_RUST", "1")


def _issues(artifacts) -> list[dict]:
    """Every issue object of every output document, wherever it sits."""
    found = []

    def visit(value):
        if isinstance(value, dict):
            if isinstance(value.get("code"), str) and isinstance(value.get("detail"), str):
                found.append(value)
            for item in value.values():
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
    visit(artifacts)
    return found


def test_no_issue_of_the_scan_carries_a_synthetic_secret(on):
    files = {**FLOWS, **SECRETS}
    files["agent/src/main.rs"] = "mod extra;\n" + files["agent/src/main.rs"]
    artifacts = scan_snapshot(snapshot(files), "scan-secrets")
    issues = _issues(artifacts)
    # the planted code is reported (not silently dropped), so the check below reads issues that quote it
    texts = [issue["detail"] for issue in issues]
    assert any("guarded.py" in text for text in texts), texts
    assert any("extra.rs" in text for text in texts), texts
    leaked = [text for text in texts if MARK in text]
    assert leaked == [], json.dumps(leaked, ensure_ascii=False, indent=1)
    # the Compose / DSN secrets of the fixture are not in any issue either
    assert not [text for text in texts if "S3CR3T" in text]


@pytest.mark.parametrize("text, expected", [
    ('dependencies make_guard("S3CR3T-0123") is not read', 'dependencies make_guard("…") is not read'),
    ("decorator signed('k-S3CR3T', \"x\")", "decorator signed('…', \"…\")"),
    ('route "/api/{id}" is kept', 'route "/api/{id}" is kept'),
    ("the project's routes and the caller's", "the project's routes and the caller's"),
    ('token="abc" here', "token=REDACTED here"),
    ("postgresql://app:pw@db:5432/x", "postgresql://db:5432/x"),
    # a setting name is kept (it says which value); a one-word all-caps literal may be the value
    ('validation_alias=AliasChoices("A_URL", "B_URL")', 'validation_alias=AliasChoices("A_URL", "B_URL")'),
    ('Checker("S3CR3T")', 'Checker("…")'),
    # a quoted URL keeps scheme, host, port and path, never its credentials or query values
    ("fallback 'http://localhost:8080' when unset", "fallback 'http://localhost:8080' when unset"),
    ("base 'https://u:S3CR3T@api:443/v1?key=S3CR3T'", "base 'https://api:443/v1?key=REDACTED'"),
    # fourth review: prefixed and triple-quoted literals, a literal cut off by a shortened text
    ('@app.get(prefix(f"sk_live_S3CR3T"))', '@app.get(prefix("…"))'),
    ("b'S3CR3T' r'S3CR3T' u\"S3CR3T\"", "'…' '…' \"…\""),
    ('a """multi S3CR3T""" b', 'a """…""" b'),
    ('make_path(SOME_LONG_ARGUMENT, "sk_live_S3', 'make_path(SOME_LONG_ARGUMENT, "…'),
    # a Rust path is no secret pair; a lifetime is no quote
    ("value of auth::base_url() is not static", "value of auth::base_url() is not static"),
    ("config::token::get() is not static", "config::token::get() is not static"),
    ("&'static str and Foo<'a> are kept", "&'static str and Foo<'a> are kept"),
    (None, None),
])
def test_safe_issue_masks_quoted_literals_but_paths(text, expected):
    assert safe_issue(text) == expected
