"""Compile the Kotlin fixture, package its CI symbols, and compare two scans."""

import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from sade_common.ci_symbols import MODULE_SOURCE_SCOPE
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts


FIXTURE = Path(__file__).resolve().parent
ROOT = FIXTURE.parents[3]
MODULE = FIXTURE.relative_to(ROOT).as_posix()
SOURCE = Path("src/main/kotlin/demo/Notify.kt")
sys.path.insert(0, str(ROOT / "deploy/integrations/spring"))
from ci_scan import policy, scan_request  # noqa: E402
from compare_kotlin_scans import compare  # noqa: E402


def _provenance(raw: bytes) -> dict[str, str]:
    return {"source_sha256": sha256(raw).hexdigest(),
            "source_blob_hash": sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}


def _write(folder: Path, artifacts: dict) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("code_inventory.json", "code_flow.json"):
        (folder / name).write_text(json.dumps(artifacts[name], indent=2) + "\n")


def run(plugin_jar: Path, revision: str, output: Path) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Expected a full lower-case commit SHA")
    plugin_jar = plugin_jar.resolve(strict=True)
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    files = {f"{MODULE}/{path}": (FIXTURE / path).read_text()
             for path in (SOURCE, Path("build.gradle.kts"), Path("settings.gradle.kts"))}
    snapshot = lambda selected: SourceSnapshot("fixture/kotlin-proof",
                                               "https://github.com/fixture/kotlin-proof",
                                               revision, None, selected)
    source = scan_snapshot(snapshot(files), "kotlin-source-proof")
    validate_artifacts(source)
    _write(output / "source", source)

    build = {"repository_id": "github.com/fixture/kotlin-proof", "commit": revision,
             "module": MODULE, "build_id": f"kotlin-proof-{revision[:12]}", "artifact_sha256": None}
    approved = {SOURCE.as_posix(): _provenance((FIXTURE / SOURCE).read_bytes())}
    conf = {"repo": "fixture/kotlin-proof", "branch": "main", "build": build,
            "source_manifest_scope": MODULE_SOURCE_SCOPE, "approved_sources": approved,
            "approved_dependencies": {},
            "toolchain": {"jdk": "21", "spring_boot": "none",
                          "build_tool": {"name": "gradle", "version": "8.14"}}}
    report = output / "kotlin.tsv"
    policy_path = output / "approved.tsv"
    policy_path.write_text(policy(conf, report))
    resolved_path = output / "resolved-gavs.json"
    subprocess.run([
        "gradle", "--no-daemon", "-p", str(FIXTURE), "clean", "compileKotlin", "sadeResolvedGavs",
        f"-PsadePluginJar={plugin_jar}", f"-PsadePolicy={policy_path}",
        f"-PsadeKotlinReport={report}", f"-PsadeResolvedGavs={resolved_path}",
    ], check=True, timeout=360)
    body = scan_request(conf, build, output / "missing-java.tsv", resolved_path, report)
    (output / "sade-ci-input.json").write_text(json.dumps(body, indent=2) + "\n")
    with_ci = {**files, ".sade-ci/sade-ci-input.json": json.dumps(body)}
    enriched = scan_snapshot(snapshot(with_ci), "kotlin-build-proof")
    validate_artifacts(enriched)
    _write(output / "build", enriched)
    truth = {"apis": [["POST", "/notify"]],
             "calls": [["Notify.notify", "Clients.create"],
                       ["Notify.notify", "EmailClient.send"]]}
    result = compare(output / "source", output / "build", truth)
    (output / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    before, after = result["source_only"], result["build_enriched"]
    if not (before["api_recall"] == after["api_recall"] == 1
            and (before["call_recall"] or 0) < (after["call_recall"] or 0)
            and after["compiler_resolved_calls"] > 0):
        raise AssertionError(f"Kotlin compiler evidence did not improve the reviewed calls: {result}")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-jar", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.plugin_jar, args.revision, args.out), indent=2))


if __name__ == "__main__":
    main()
