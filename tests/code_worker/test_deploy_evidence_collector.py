"""The public deployment action captures the running image against the CI release."""

import hashlib
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile

import pytest


@pytest.mark.parametrize("case", ["match", "wrong_jar", "changed_container", "wrong_gateway"])
def test_docker_deployment_evidence(tmp_path, monkeypatch, capsys, case):
    script = Path(__file__).resolve().parents[2] / "deploy/integrations/spring/collect_deployment.py"
    spec = importlib.util.spec_from_file_location("collect_deployment", script)
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)

    release = tmp_path / "release"
    release.mkdir()
    jar = release / "service.jar"
    with ZipFile(jar, "w") as archive:
        archive.writestr("BOOT-INF/classes/application.properties", "server.servlet.context-path=/orders\n")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    commit = "a" * 40
    image = "sha256:" + "b" * 64
    (release / "sade-ci-input.json").write_text(json.dumps({
        "build": {"commit": commit, "module": "orders", "build_id": "123-1", "artifact_sha256": digest},
    }))
    (release / "sade-build-evidence.json").write_text(json.dumps({
        "service": "orders", "build": {"revision": commit, "sha256": digest},
    }))
    gateway = tmp_path / "gateway.json"
    gateway.write_text(json.dumps({
        "image_digest": image, "config_revision": "another-config" if case == "wrong_gateway" else "config-1",
        "observed_at": "2025-01-01T00:00:00Z",
        "gateway_routes": [{"host": "api.example.test", "method": "GET", "path": "/orders"}],
    }))
    inspected = {
        "Id": "c" * 64, "State": {"Running": True, "StartedAt": "2024-01-01T00:00:00Z"},
        "Args": ["-jar", "out/app.jar"],
        "Config": {"Image": f"registry.example.test/orders@{image}", "WorkingDir": "/opt/orders", "Env": [
            "SERVER_PORT=8080", "MANAGEMENT_SERVER_PORT=9090", "MANAGEMENT_SERVER_ADDRESS=127.0.0.1",
        ]},
    }
    requests = []

    def docker(*args, stdout=None):
        requests.append(args)
        if args[0] == "inspect":
            current = dict(inspected)
            if case == "changed_container" and len(requests) > 1:
                current["State"] = {"Running": True, "StartedAt": "2025-01-02T00:00:00Z"}
            return json.dumps([current]).encode()
        if args[0] == "cp":
            assert args[-2] == f"{inspected['Id']}:/opt/orders/out/app.jar"
            Path(args[-1]).write_bytes(b"different" if case == "wrong_jar" else jar.read_bytes())
        elif args[0] == "exec":
            assert args[-1] == "http://127.0.0.1:9090/actuator/mappings"
            stdout.write(json.dumps({
                "contexts": {"orders": {"mappings": {"dispatcherServlets": {"dispatcherServlet": [
                    {"details": {"handlerMethod": {"className": "orders.Controller", "name": "list"},
                                 "requestMappingConditions": {"methods": ["GET"], "patterns": ["/orders"]}}},
                ]}}}},
            }).encode())
        return b""

    monkeypatch.setattr(collector, "_docker", docker)
    output = tmp_path / "sade-build-evidence.json"
    command = ["--container", "orders", "--ci-release", str(release), "--ci-build-id", "123-1",
               "--revision", commit, "--environment", "prod", "--deployment-version", "1.0",
               "--release-image", inspected["Config"]["Image"], "--config-revision", "config-1",
               "--gateway-export", str(gateway), "--out", str(output)]
    if case == "match":
        collector.main(command)
        report = json.loads(output.read_text())
        assert report["build"] == {"revision": commit, "sha256": digest}
        assert report["registered_routes"] == [{"method": "GET", "path": "/orders"}]
        assert report["gateway_routes"] == [{"host": "api.example.test", "method": "GET", "path": "/orders"}]
        assert report["capture"]["image_digest"] == image
        assert report["capture"]["context_path"] == "/orders"
    else:
        with pytest.raises(SystemExit):
            collector.main(command)
        assert not output.exists()
        assert {
            "wrong_jar": "Running JAR differs from the verified CI release",
            "changed_container": "The container changed during evidence collection",
            "wrong_gateway": "Gateway observations do not describe this deployment",
        }[case] in capsys.readouterr().err
        if case == "wrong_jar":
            assert [args[0] for args in requests] == ["inspect", "cp"]
