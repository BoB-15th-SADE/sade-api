import os
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from sade_backend.services import ai_providers

ROOT = "/api/v1/assessment-evidence"
TOKEN = "reviewer-test-token-1234567890-123456"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
POLICY = "3.1.4-1"
RECORD = "3.1.4-2"


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("SADE_EVIDENCE_REVIEWERS", '{"qa-reviewer":"' + TOKEN + '"}')
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())


def test_evidence_requires_configured_credentials(client, monkeypatch):
    monkeypatch.delenv("SADE_EVIDENCE_REVIEWERS", raising=False)
    assert client.get(ROOT + "/availability").json() == {"enabled": False}
    assert client.get(ROOT).status_code == 503
    monkeypatch.setenv("SADE_EVIDENCE_REVIEWERS", '{"qa-reviewer":"' + TOKEN + '"}')
    monkeypatch.setenv("SADE_SECRET_KEY", Fernet.generate_key().decode())
    assert client.get(ROOT + "/availability").json() == {"enabled": True}
    assert client.get(ROOT).status_code == 401
    assert client.get(ROOT, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get(ROOT, headers=AUTH).status_code == 200


def test_rejects_invalid_upload_and_pass_without_linked_evidence(client, enabled):
    bad = client.post(ROOT, headers=AUTH, data={"kind": "procedure", "scope": "회사 전체"},
                      files={"file": ("invalid.pdf", b"invalid", "application/pdf")})
    assert bad.status_code == 422
    missing = client.post(ROOT + f"/reviews/{POLICY}", headers=AUTH,
                          json={"status": "satisfied", "reason": "검토 완료", "link_ids": [], "base_version": 0})
    assert missing.status_code == 422


def test_company_procedure_and_change_history_end_to_end(client, conn, enabled, monkeypatch):
    directory = os.environ.get("SADE_EVIDENCE_TEST_DIR")
    if not directory:
        pytest.skip("SADE_EVIDENCE_TEST_DIR is not set (two local-only PDFs)")
    source = Path(directory)

    def fake_model(provider, model, credential, region, system, payload, schema, **kwargs):
        assert provider == "gemini" and model == ai_providers.FREE_MODEL
        assert credential == {"api_key": "test-only"}
        page = payload["pages"][0]
        assert "file" not in payload and "reviewer" not in payload
        assert "DEMO_ONLY_VALUE" not in page["text"]
        # Preserve the model boundary. The service still has to extract and validate the real PDF quote.
        check = POLICY if payload["kind"] == "procedure" else RECORD
        suggestions = [
            {"check_id": check, "page": page["page"], "quote": page["text"].splitlines()[0], "note": "관련 근거"},
            {"check_id": RECORD, "page": page["page"], "quote": "Never present in the PDF", "note": "가짜 인용"},
        ]
        if payload["kind"] == "mixed":
            suggestions.append({
                "check_id": POLICY, "page": page["page"], "quote": page["text"].splitlines()[-1], "note": "절차서 부록",
            })
        return schema.model_validate({"suggestions": suggestions}), {}

    monkeypatch.setattr(ai_providers, "generate", fake_model)
    monkeypatch.setenv("SADE_AI_GEMINI_KEY", "test-only")

    def response(request, expected=200):
        assert request.status_code == expected, request.text
        return request.json()

    def upload(filename, kind):
        return response(client.post(ROOT, headers=AUTH, data={"kind": kind, "scope": "회사 전체", "version": "v1"},
                                    files={"file": (filename, (source / filename).read_bytes(), "application/pdf")}), 201)

    def suggest(document):
        doc = ROOT + "/" + document["id"]
        preview = response(client.get(doc + "/pages", headers=AUTH))
        assert preview["pages"][0]["text"]
        return response(client.post(doc + "/suggestions", headers=AUTH, json={"pages": [1]}))["suggestions"]

    def attach(document, suggestion):
        return response(client.post(ROOT + "/links", headers=AUTH, json={
            "document_id": document["id"], **{k: suggestion[k] for k in ("check_id", "page", "quote")},
        }), 201)

    def review(check, status, ids, base_version):
        return client.post(ROOT + f"/reviews/{check}", headers=AUTH,
                           json={"status": status, "reason": "시험 검토", "link_ids": ids, "base_version": base_version})

    procedure = upload("procedure.pdf", "procedure")
    assert upload("procedure.pdf", "procedure")["id"] == procedure["id"]
    download = client.get(ROOT + "/" + procedure["id"] + "/file", headers=AUTH)
    assert download.content == (source / "procedure.pdf").read_bytes()
    assert download.headers["content-disposition"].startswith("attachment")
    assert client.get(ROOT + "/" + procedure["id"] + "/file").status_code == 401
    stored = conn.execute("SELECT pdf, pages FROM ops.framework_evidence_documents WHERE id=%s",
                          (procedure["id"],)).fetchone()
    assert b"%PDF" not in stored[0] and b"Fictional company" not in stored[1]
    proposal = suggest(procedure)
    assert [s["check_id"] for s in proposal] == [POLICY]
    with monkeypatch.context() as mocked:
        def fake_masked_quote(*args, **kwargs):
            return args[6].model_validate({"suggestions": [
                {"check_id": POLICY, "page": 1, "quote": "[제거]", "note": "원문에 없는 마스킹 표기"},
            ]}), {}
        mocked.setattr(ai_providers, "generate", fake_masked_quote)
        assert suggest(procedure) == []
    assert response(client.get(ROOT, headers=AUTH))["reviews"] == []
    first = attach(procedure, proposal[0])
    assert response(review(POLICY, "satisfied", [first["id"]], 0))["reviewer"] == "qa-reviewer"
    assert response(review(RECORD, "insufficient", [], 0))["status"] == "insufficient"
    assert review(RECORD, "satisfied", [first["id"]], 1).status_code == 422

    records = upload("change-record.pdf", "mixed")
    proposal = suggest(records)
    assert {s["check_id"] for s in proposal} == {POLICY, RECORD}
    by_check = {s["check_id"]: s for s in proposal}
    assert attach(records, by_check[POLICY])["document_id"] == records["id"]
    second = attach(records, by_check[RECORD])
    assert response(review(RECORD, "satisfied", [second["id"]], 1))["version"] == 2
    assert review(RECORD, "insufficient", [], 1).status_code == 409
    state = response(client.get(ROOT, headers=AUTH))
    assert len(state["documents"]) == 2
    assert {row["check_id"]: row["status"] for row in state["reviews"]} == {
        POLICY: "satisfied", RECORD: "satisfied",
    }
    assert conn.execute("SELECT count(*) FROM ops.framework_evidence_reviews").fetchone()[0] == 3
