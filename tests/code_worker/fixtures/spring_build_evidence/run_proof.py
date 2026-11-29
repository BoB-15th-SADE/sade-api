"""Build a disposable Spring Boot app and verify SADE against its actual registrations."""

import argparse
import hashlib
from itertools import chain
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from sade_analysis_worker.mapping import MappingInputs, build_results
from sade_code_worker.analysis.sensitive.validation import validate
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.build_evidence import collect_build_evidence

FIXTURE = Path(__file__).resolve().parent
LIBRARY_PATH = "/fixture/library"
APP_PATH = "/fixture/app"
SERVICE = "route-proof"
WINDOW = {"from": "2026-01-01T00:00:00Z", "to": "2026-01-01T00:05:00Z"}


def java_binary() -> str:
    java = shutil.which("java")
    if not java:
        raise RuntimeError("Java is required to run the Spring proof")
    if sys.platform != "win32":
        return java
    settings = subprocess.run([java, "-XshowSettings:properties", "-version"],
                              capture_output=True, text=True, check=True, timeout=15)
    home = re.search(r"^\s*java\.home = (.+)$", settings.stderr, re.MULTILINE)
    if not home:
        raise RuntimeError("Could not resolve the Java installation")
    return str(Path(home[1].strip()) / "bin/java.exe")


def observe_mappings(jar: Path, profile: str, java: str) -> dict:
    log_path = jar.parent / f"{profile}.log"
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen([
            java, "-jar", str(jar), "--server.address=127.0.0.1", "--server.port=0",
            f"--spring.profiles.active={profile}", "--management.endpoints.web.exposure.include=mappings",
            "--spring.output.ansi.enabled=never",
        ], cwd=jar.parent, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline and process.poll() is None:
                output = log_path.read_text(encoding="utf-8", errors="replace")
                port = re.search(r"Tomcat started on port (\d+)", output)
                if port:
                    try:
                        with urlopen(f"http://127.0.0.1:{port[1]}/actuator/mappings", timeout=2) as response:
                            return json.load(response)
                    except OSError:
                        pass
                time.sleep(0.25)
            raise RuntimeError(log_path.read_text(encoding="utf-8", errors="replace")[-6000:])
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def run_scan(files: dict[str, str], revision: str) -> dict:
    snapshot = SourceSnapshot("fixture/shop", "https://example.invalid/fixture/shop", revision, None, files)
    artifacts = scan_snapshot(snapshot, "spring-build-proof")
    validate("inventory", artifacts["code_inventory.json"])
    return artifacts


def assert_routes(mappings: dict, expected: set[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    routes = set()
    for value in mappings["contexts"].values():
        for mapping in value["mappings"]["dispatcherServlets"]["dispatcherServlet"]:
            details = mapping.get("details") or {}
            conditions = details.get("requestMappingConditions") or {}
            handler = details.get("handlerMethod") or {}
            for pattern in conditions.get("patterns") or []:
                if pattern.startswith("/fixture/"):
                    for method in conditions.get("methods") or []:
                        routes.add((method, pattern, handler["className"] + "#" + handler["name"]))
    assert set(routes) == expected, routes
    return sorted(routes)


def fixture_revision() -> str:
    digest = hashlib.sha256()
    for path in sorted(chain(FIXTURE.rglob("pom.xml"), FIXTURE.rglob("*.java"), FIXTURE.rglob("*.imports"))):
        if "target" not in path.relative_to(FIXTURE).parts:
            digest.update(path.relative_to(FIXTURE).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:40]


def check_runtime_observation(artifacts: dict, report: dict) -> dict:
    logs = {"sade.window": WINDOW, "sade.apis": [], "sade.route_observations": [
        {"service": SERVICE, "method": "GET", "path": LIBRARY_PATH,
         "version": report["capture"]["deployment_version"], "environment": environment,
         "log_entries": count, "first_seen": WINDOW["from"], "last_seen": WINDOW["to"]}
        for environment, count in (("fixture", 2), ("other-environment", 9))
    ]}
    result, _ = build_results(MappingInputs(
        "spring-build-proof", code_inventory=artifacts["code_inventory.json"],
        code_flow=artifacts["code_flow.json"], log_inventory=logs,
    ))
    record = next(row for row in result["sade.apis"] if row["sade.path_template"] == LIBRARY_PATH)
    captures = record["sade.code"]["library"]["captures"]
    assert len(captures) == 1 and captures[0]["observation"]["log_entries"] == 2, captures
    return record["sade.code"]["library"]


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--maven", default="mvn.cmd" if sys.platform == "win32" else "mvn")
    parser.add_argument("--maven-settings", type=Path)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--revision", help="Full checkout SHA when run in CI")
    args = parser.parse_args()
    source = (FIXTURE / "shop/java/fixture/app/Shop.java").read_text(encoding="utf-8")
    revision = args.revision or fixture_revision()
    files = {"src/main/java/fixture/app/Shop.java": source,
             "src/main/resources/application.properties": f"spring.application.name={SERVICE}\n"}
    java = java_binary()
    reports = {}
    validation = {}
    with TemporaryDirectory(prefix="sade-spring-proof-") as temporary:
        work = Path(temporary)
        for module in ("route-library", "shop"):
            shutil.copytree(FIXTURE / module, work / module, ignore=shutil.ignore_patterns("target"))
        shutil.copy2(FIXTURE / "pom.xml", work)
        command = [args.maven, "-B", "-q", "-DskipTests"]
        if args.offline:
            command.append("--offline")
        if args.maven_settings:
            command.extend(["--settings", str(args.maven_settings.resolve())])
        started = time.perf_counter()
        subprocess.run([*command, "package"], cwd=work, check=True, timeout=360)
        build_duration = round(time.perf_counter() - started, 3)
        jar = work / "shop/target/shop-1.0.jar"
        candidate_only = collect_build_evidence(jar, SERVICE, revision=revision)
        assert any(row["path"] == LIBRARY_PATH for row in candidate_only["library_candidates"])
        artifacts = run_scan({**files, "sade-build-evidence.json": json.dumps(candidate_only)}, revision)
        assert LIBRARY_PATH not in {row["path"] for row in artifacts["code_inventory.json"]["apis"]}
        for profile, registered in (("library-off", False), ("library-on", True)):
            mappings = observe_mappings(jar, profile, java)
            expected_library = ("GET", LIBRARY_PATH, "fixture.lib.LibraryRoutes#read")
            expected = {("GET", APP_PATH, "fixture.app.Shop#read")}
            if registered:
                expected.add(expected_library)
            runtime = assert_routes(mappings, expected)
            started = time.perf_counter()
            evidence = collect_build_evidence(jar, SERVICE, mappings, revision=revision,
                                              profile=profile, deployment_version=f"1.0-{profile}", environment="fixture")
            every_route = [(row["method"], row["path"], row["handler"]) for row in evidence["library_routes"]]
            # Spring Boot's own /error and actuator routes are library APIs too (they are reachable); this proof is
            # about the fixture library, which only one profile registers.
            routes = [route for route in every_route if route[2].startswith("fixture.")]
            assert routes == ([expected_library] if registered else []), every_route
            assert all(route[2].startswith("org.springframework.") for route in every_route if route not in routes), every_route
            candidate = next(row for row in evidence["library_candidates"] if row["path"] == LIBRARY_PATH)
            assert candidate["auto_configurations"] == ["fixture.lib.LibraryAutoConfiguration"], candidate
            reports[profile] = evidence
            validation[profile] = {"spring_fixture_routes": runtime, "library_candidate": candidate,
                                   "sade_registered_routes": routes, "missed": 0, "incorrect": 0,
                                   "collection_seconds": round(time.perf_counter() - started, 3)}
    assert len({report["build"]["sha256"] for report in reports.values()}) == 1
    artifacts = run_scan({**files, **{
        f".sade-ci/{profile}/sade-build-evidence.json": json.dumps(report) for profile, report in reports.items()
    }}, revision)
    rows = artifacts["code_inventory.json"]["apis"]
    paths = {row["path"] for row in rows}
    spring_paths = {route["path"] for report in reports.values() for route in report["library_routes"]
                    if route["handler"].startswith("org.springframework.")}
    assert {path for path in paths if path.startswith("/fixture/")} == {APP_PATH, LIBRARY_PATH}, paths
    assert {path for path in paths if not path.startswith("/fixture/")} <= spring_paths, paths
    observation = check_runtime_observation(artifacts, reports["library-on"])
    out = args.out.resolve()
    for profile, report in reports.items():
        write_json(out / profile / "sade-build-evidence.json", report)
    write_json(out / "code_inventory.json", artifacts["code_inventory.json"])
    summary = {"source_revision_kind": "checkout_commit" if args.revision else "local_fixture_digest",
               "source_revision": revision, "build_seconds": build_duration,
               "jar_sha256": reports["library-on"]["build"]["sha256"],
               "profile_results": validation, "candidate_only_added_to_inventory": False,
               "synthetic_log_fixture": {"matching_environment_entries": 2, "other_environment_entries": 9,
                                         "result": observation}}
    write_json(out / "proof.json", summary)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
