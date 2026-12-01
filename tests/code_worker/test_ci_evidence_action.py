"""The build evidence action collects every manifest service and validates the input mode."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "deploy/integrations/spring/collect_ci_evidence.py"


@pytest.mark.parametrize("duplicate", [False, True])
def test_action_collects_jars_by_service(tmp_path, duplicate):
    jar = tmp_path / "service.jar"
    with ZipFile(jar, "w") as archive:
        archive.writestr("BOOT-INF/classes/application.properties", "spring.application.name=fixture")
    names = ["orders", "orders" if duplicate else "catalog"]
    manifest = tmp_path / "jars.json"
    manifest.write_text(json.dumps([{"jar": jar.name, "service": name} for name in names]))
    output = tmp_path / "reports"
    action_output = tmp_path / "outputs"
    env = {**os.environ, "SADE_JAR_MANIFEST": str(manifest), "SADE_OUTPUT": str(output), "SADE_REVISION": "a" * 40,
           "GITHUB_OUTPUT": str(action_output), "SADE_JAR": "", "SADE_MAVEN_MODULE": ""}
    run = subprocess.run([sys.executable, str(SCRIPT)], cwd=tmp_path, env=env, capture_output=True, text=True)
    if duplicate:
        assert run.returncode != 0
        assert "Service names in the JAR manifest must be unique" in run.stderr
        assert not output.exists()
    else:
        assert run.returncode == 0, run.stderr
        for name in names:
            report = output / name / "sade-build-evidence.json"
            document = json.loads(report.read_text())
            assert document["service"] == name
            assert document["build"]["sha256"] == hashlib.sha256(jar.read_bytes()).hexdigest()
            assert str(report) in action_output.read_text()
