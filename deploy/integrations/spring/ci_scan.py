"""Prepare compiler allowlists or write a pinned SADE scan request from approved CI inputs."""

import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import re

from sade_common.ci_capture import package_compiler_capture
from sade_common.ci_symbols import (
    MAX_ATTACHMENT_BYTES, MODULE_SOURCE_SCOPE, module_source_manifest, module_source_path, source_path,
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(value, lengths=(64,)):
    return isinstance(value, str) and len(value) in lengths and re.fullmatch("[a-f0-9]+", value)


def safe_text(value, limit=512):
    return isinstance(value, str) and 0 < len(value) <= limit and value == value.strip() and value.isprintable()


def repository_path(value):
    return (safe_text(value) and "\\" not in value and ":" not in value
            and all(part not in ("", ".", "..") for part in value.split("/")))


def gav(value):
    return isinstance(value, str) and re.fullmatch(r"[\w.-]+:[\w.-]+:[\w.+-]+", value, re.ASCII)


def load_inputs(path):
    conf = json.loads(path.read_text(encoding="utf-8"))
    repo, branch = conf["repo"], conf["branch"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo), "Expected repo as owner/name")
    require(safe_text(branch) and not branch.startswith("/") and ".." not in branch, "Expected a safe branch name")
    declared = conf["build"]
    build = {key: declared.get(key) for key in ("repository_id", "commit", "module", "build_id", "artifact_sha256")}
    require(re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?/" + re.escape(repo.lower()), build["repository_id"]),
            "Expected the connection host and lower-case owner/name as repository_id")
    require(digest(build["commit"], (40,)), "Expected a full lower-case Git commit")
    module = build["module"]
    require(module == "." or repository_path(module), "Expected a repository-relative module")
    scan_root = conf.get("scan_root")
    require(scan_root is None or (repository_path(scan_root) and
            (module == scan_root or module.startswith(scan_root + "/"))), "Module must be within scan_root")
    require(build["build_id"] is None or safe_text(build["build_id"]), "Invalid build_id")
    require(build["artifact_sha256"] is None or digest(build["artifact_sha256"]), "Invalid artifact_sha256")
    require(build["build_id"] or build["artifact_sha256"], "A build ID or deployed artifact SHA-256 is required")
    scope = conf.get("source_manifest_scope")
    require(scope is None or scope == MODULE_SOURCE_SCOPE, "Unsupported source manifest scope")
    if scope is None:
        require(digest(conf.get("source_manifest_sha256")), "Expected the pinned CodeScan source manifest SHA-256")
    else:
        require("source_manifest_sha256" not in conf, "A module source manifest is calculated from approved sources")
    sources = conf["approved_sources"]
    require(isinstance(sources, dict) and sources, "Provide an explicit nonempty source allowlist")
    for file, provenance in sources.items():
        require(repository_path(file) and source_path(file), "Invalid module-relative Java or Kotlin path")
        if scope == MODULE_SOURCE_SCOPE:
            require(module_source_path(file, "."), "Module scope requires JVM main sources in the standard source roots")
        require(set(provenance) == {"source_sha256", "source_blob_hash"}
                and digest(provenance["source_sha256"]) and digest(provenance["source_blob_hash"], (40, 64)),
                "Each approved source needs a SHA-256 and Git blob hash")
    dependencies = conf.get("approved_dependencies", {})
    require(isinstance(dependencies, dict) and all(gav(coordinate) for coordinate in dependencies),
            "Approved dependencies must be keyed by Maven group:artifact:version")
    for entry in dependencies.values():
        require(isinstance(entry, dict) and entry and entry.keys() <= {"binary", "sources"},
                "Only binary and sources files may be approved")
        for artifact in entry.values():
            file = artifact["path"]
            require(safe_text(file, 4096) and Path(file).is_absolute() and file.endswith(".jar")
                    and digest(artifact["sha256"]), "Approval requires an absolute JAR path and SHA-256")
    return conf, build


def read_bounded(path):
    require(path.is_file(), "Approved input must be a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_ATTACHMENT_BYTES + 1)
    require(len(data) <= MAX_ATTACHMENT_BYTES, "An approved input exceeds the per-file 4 MiB limit")
    return data


def policy(conf, report):
    require(not report.exists(), "Use a fresh report path for this compiler execution")
    rows = [f"{file}\t{data['source_sha256']}" for file, data in sorted(conf["approved_sources"].items())]
    jars = {}
    for entry in conf.get("approved_dependencies", {}).values():
        if binary := entry.get("binary"):
            path = Path(binary["path"]).resolve(strict=True)
            require(path.is_file() and safe_text(str(path), 4096), "Approved binary must be a regular JAR file")
            require(path not in jars, "A binary path may be approved only once")
            jars[path] = binary["sha256"]
    rows += [f"jar\t{path}\t{value}" for path, value in sorted(jars.items())]
    return "\n".join(rows) + "\n"


def scan_request(conf, build, report, resolved_path, kotlin_report=None):
    resolved = json.loads(resolved_path.read_text(encoding="utf-8"))
    require(isinstance(resolved, list) and all(gav(item) for item in resolved), "Expected a JSON array of resolved GAVs")
    resolved = set(resolved)
    toolchain = conf["toolchain"]
    require(isinstance(toolchain, dict) and set(toolchain) == {"jdk", "spring_boot", "build_tool"}
            and safe_text(toolchain["jdk"]) and safe_text(toolchain["spring_boot"])
            and isinstance(toolchain["build_tool"], dict) and set(toolchain["build_tool"]) == {"name", "version"}
            and all(safe_text(value) for value in toolchain["build_tool"].values()), "Invalid toolchain metadata")

    prefix = "" if build["module"] == "." else build["module"] + "/"
    sources = {prefix + file: data for file, data in conf["approved_sources"].items()}
    scope = conf.get("source_manifest_scope")
    if scope == MODULE_SOURCE_SCOPE:
        source_manifest = module_source_manifest(
            {path: data["source_sha256"] for path, data in sources.items()}, build["module"]
        )
    else:
        source_manifest = conf["source_manifest_sha256"]
    require(source_manifest is not None, "Module evidence needs JVM main sources")
    reports = []
    java_header = "sade-javac-symbols-v2" if scope == MODULE_SOURCE_SCOPE else "sade-javac-symbols-v1"
    for path, header, required in ((report, java_header, False),
                                   (kotlin_report, "sade-kotlin-symbols-v2", True)):
        if path is None:
            continue
        if not path.exists():
            require(not required, "Requested Kotlin compiler report is missing")
            continue
        lines = read_bounded(path).decode("utf-8").splitlines()
        require(lines and (lines[0] == header or
                path == kotlin_report and lines[0] == "sade-kotlin-symbols-v1"), "Unsupported compiler report")
        # Compiler reports use module-relative files; CodeScan uses repository-relative files.
        for i, line in enumerate(lines[1:], 1):
            fields = line.split("\t")
            if len(fields) > 1 and fields[0] in {"C", "F", "O", "U", "T"}:
                fields[1] = prefix + fields[1]
                lines[i] = "\t".join(fields)
        raw = ("\n".join(lines) + "\n").encode("utf-8")
        require(len(raw) <= MAX_ATTACHMENT_BYTES, "Scoped compiler report exceeds the per-file 4 MiB limit")
        reports.append(raw)

    approved, dependencies, encoded_size = {}, [], 0
    for coord, entry in sorted(conf.get("approved_dependencies", {}).items()):
        if coord not in resolved:
            continue
        dependency = {"gav": coord}
        for kind, artifact in sorted(entry.items()):
            data = read_bounded(Path(artifact["path"]))
            actual = sha256(data).hexdigest()
            require(actual == artifact["sha256"], "Approved JAR digest mismatch")
            ref = f"ci-artifact:{coord}:{kind}:{actual}"
            require(len(ref) <= 1024 and len(approved) < 128, "CI attachment limit exceeded")
            encoded_size += 4 * ((len(data) + 2) // 3)
            require(encoded_size <= 32 * 1024 * 1024, "CI request exceeds the endpoint limits")
            approved[ref] = data
            dependency.update({f"{kind}_ref": ref, f"{kind}_sha256": actual})
        dependencies.append(dependency)

    manifest, _ = package_compiler_capture(
        build=build, toolchain=toolchain, source_manifest_sha256=source_manifest, source_manifest_scope=scope,
        approved_sources=sources, raw_report=None, resolved_gavs=resolved, approved_dependencies=dependencies,
        approved_attachments=approved, symbol_ref="ci-artifact:compiler-symbols:pending")
    coverages, captured_languages = [], set()
    for raw in reports:
        captured, symbols = package_compiler_capture(
            build=build, toolchain=toolchain, source_manifest_sha256=source_manifest, source_manifest_scope=scope,
            approved_sources=sources, raw_report=raw, resolved_gavs=resolved, approved_dependencies=dependencies,
            approved_attachments=approved, symbol_ref="ci-artifact:compiler-symbols:pending")
        if symbols is None:
            continue
        attachment = next(item for item in captured["payload"]["attachments"] if item["kind"] == "compiler_symbols")
        ref = "ci-artifact:compiler-symbols:" + attachment["sha256"]
        attachment["ref"] = ref
        manifest["payload"]["attachments"].append(attachment)
        approved[ref] = symbols
        coverages.append(captured["payload"]["coverage"])
        captured_languages.add(attachment["language"])
    if coverages:
        expected_languages = {"kotlin" if file.endswith(".kt") else "java" for file in sources}
        manifest["payload"]["coverage"] = ("complete" if all(c == "complete" for c in coverages)
                                                    and expected_languages <= captured_languages else "partial")
    attachments = {}
    for item in manifest["payload"]["attachments"]:
        data = approved[item["ref"]]
        require(sha256(data).hexdigest() == item["sha256"], "Packaged attachment digest mismatch")
        attachments[item["ref"]] = b64encode(data).decode("ascii")
    require(len(attachments) <= 128 and sum(map(len, attachments.values())) <= 32 * 1024 * 1024
            and len(json.dumps(manifest)) <= 1_000_000, "CI request exceeds the endpoint limits")
    return {"repo": conf["repo"], "branch": conf["branch"], "scan_root": conf.get("scan_root"),
            "build": {key: value for key, value in build.items() if key != "repository_id"},
            "ci": {"manifest": manifest, "attachments": attachments}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("policy", "package"))
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--resolved-gavs", type=Path)
    parser.add_argument("--kotlin-report", type=Path)
    args = parser.parse_args()
    try:
        conf, build = load_inputs(args.approval)
        if args.mode == "policy":
            value = policy(conf, args.report)
        else:
            require(args.resolved_gavs is not None, "--resolved-gavs is required for package")
            body = scan_request(conf, build, args.report, args.resolved_gavs, args.kotlin_report)
            value = json.dumps(body, ensure_ascii=True, separators=(",", ":")) + "\n"
        # Never overwrite an earlier policy, report, or request, or print its contents.
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(value)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        message = str(exc) if type(exc) is ValueError else "Invalid approval data, unreadable input, or output already exists"
        parser.exit(2, message + "\n")


if __name__ == "__main__":
    main()
