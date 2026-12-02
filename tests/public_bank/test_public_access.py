"""Black-box checks for the public bank listener, independent of the seed builder."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient
from sade_backend.services.ai_providers import ProviderError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy/public-bank"))
from public_chat import Chat
from server import create_app

PREFIX = "/api/v1/demo"
RUN = "run-public-bank-v1"
TOKEN = "synthetic-acceptance-only"


@pytest.fixture
def listener(tmp_path, monkeypatch):
    monkeypatch.setenv("SADE_DEMO_AI_TOKEN", TOKEN)
    monkeypatch.delenv("SADE_DEMO_AI_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SADE_DEMO_COUNTER_FILE", str(tmp_path / "quota.sqlite3"))
    monkeypatch.setenv("SADE_DEMO_QUESTIONS_PER_DAY", "2")
    calls = []

    def model(provider, model_name, credentials, region, system, payload, response_type, **kwargs):
        assert credentials == {"api_key": TOKEN}
        assert TOKEN not in json.dumps(payload)
        assert "credentials" not in payload["facts"]
        calls.append(payload)
        return response_type(answer=payload["question"]), None

    rows = [dict(id=str(i), service="review", method="GET", path=f"/reviews/{i}",
                 summary="Review", domain="Audit", priority="P3", calls=1,
                 access_scope="internal", sources=["code"], edges=[], reasons=[], missing=[],
                 fields=[], deployments=[], assessments=[], trace_ids=[], rule_version="test", scope_evidence=[])
            for i in range(1054)]
    snap = tmp_path / "snapshot.json"
    snap.write_text(json.dumps(dict(run_id=RUN, data_version="test", records=rows, cases=[], ledger_api_id="0",
                                    edges=[], traces=[], nodes=[], comparison={})), encoding="utf-8")
    app = create_app(snap, chat=Chat(generate=model))
    return app, snap, calls


def test_two_visitors_cannot_modify_shared_analysis_or_access_each_others_chat(listener):
    app, snap, calls = listener
    checksum = sha256(snap.read_bytes()).digest()
    checks = ("/overview", "/inventory?page_size=100", "/apis/0", "/flows", "/cases", "/connect", "/rules")
    with TestClient(app) as client:
        before = [client.get(PREFIX + path).json() for path in checks]
        assert before[0]["total"] == before[1]["total"] == 1054
        for method, path in (
            ("POST", "/api/v1/sources/code"), ("POST", "/api/v1/jobs"), ("DELETE", "/api/v1/sources/code/1"),
            ("PATCH", "/api/v1/settings"), ("PUT", "/api/v1/rules"), ("POST", "/api/v1/assessments/runs"),
            ("POST", "/api/v1/sources/logs/upload"), ("POST", "/api/v1/ai/providers"),
            ("POST", PREFIX + "/inventory"), ("GET", "/api/v1/ai/chat/history"),
        ):
            assert client.request(method, path).status_code == 403

        def visit(n):
            return client.post(PREFIX + "/chat", json={"question": f"visitor-{n}", "api_id": str(n)})

        with ThreadPoolExecutor(max_workers=2) as visitors:
            answers = list(visitors.map(visit, (0, 1)))
        assert [(a.status_code, a.json()["answer"]) for a in answers] == [(200, "visitor-0"), (200, "visitor-1")]
        assert len(calls) == 2 and all(call["history"] == [] for call in calls)
        for payload in calls:
            assert payload["facts"]["selected_api"]["id"] == payload["question"][-1]
        assert visit(2).status_code == 429
        assert client.get(PREFIX + "/chats/visitor-0").status_code == 404
        assert client.post(PREFIX + "/chat", json={"question":"q", "token":TOKEN}).status_code == 422
        after = [client.get(PREFIX + path).json() for path in checks]
        assert after == before
        assert not any(TOKEN in json.dumps(response) for response in after)
    assert sha256(snap.read_bytes()).digest() == checksum


@pytest.mark.parametrize("file_mode", [None, "absent", "invalid-encoding"])
def test_missing_secret_keeps_navigation_available(listener, monkeypatch, tmp_path, file_mode):
    _, snap, _ = listener
    monkeypatch.delenv("SADE_DEMO_AI_TOKEN")
    if file_mode:
        mount = tmp_path / "operator-only-key"
        if file_mode == "invalid-encoding":
            mount.write_bytes(b"\xff\xfe")
        monkeypatch.setenv("SADE_DEMO_AI_TOKEN_FILE", str(mount))
    with TestClient(create_app(snap, chat=Chat())) as client:
        response = client.post(PREFIX + "/chat", json={"question":"Describe this API.", "api_id":"0"})
        assert response.status_code == 503
        overview = client.get(PREFIX + "/overview").json()
        assert overview["chat_configured"] is False and overview["total"] == 1054
        assert "operator-only-key" not in response.text


@pytest.mark.parametrize("reason,status", [("quota_exceeded", 429), ("provider_unavailable", 503)])
def test_provider_failure_keeps_other_visitors_inventory_readable(listener, reason, status):
    _, snap, _ = listener

    def fail(*args, **kwargs):
        raise ProviderError(reason)

    with TestClient(create_app(snap, chat=Chat(generate=fail))) as client:
        before = client.get(PREFIX + "/inventory").json()
        answer = client.post(PREFIX + "/chat", json={"question":"Review please."})
        assert answer.status_code == status
        assert TOKEN not in answer.text and reason not in answer.text
        assert client.get(PREFIX + "/inventory").json() == before
