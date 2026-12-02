"""An upload scan's zip stays until its job ends, so a retried attempt can read it again."""
from uuid import uuid4

from sade_code_worker import job_runner


def test_a_code_scan_that_ran_out_of_attempts_deletes_its_upload(tmp_path, monkeypatch):
    monkeypatch.setenv("SADE_CODE_UPLOAD_DIR", str(tmp_path))
    upload_id = str(uuid4())
    upload = tmp_path / f"{upload_id}.zip"
    upload.write_bytes(b"zip")
    job_runner.exhausted(None, {"kind": "code_scan", "payload": {"upload_id": upload_id}})
    assert not upload.exists()


def test_a_repository_scan_or_a_bad_upload_id_deletes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("SADE_CODE_UPLOAD_DIR", str(tmp_path))
    kept = tmp_path / "other.zip"
    kept.write_bytes(b"zip")
    job_runner.discard_upload({"source_id": "s", "repo": "acme/app"})
    job_runner.discard_upload({"upload_id": "../other"})
    assert kept.exists()
