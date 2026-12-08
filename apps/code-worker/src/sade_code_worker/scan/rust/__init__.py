"""Rust (behind SADE_LANG_RUST): outbound HTTP requests sent with reqwest, as shared-IR Call facts (stage 4,
clients_db.md D).

A crate whose Cargo.toml depends on reqwest at run time is a service (cargo.py, R-RQ-01..06); its node comes from here
and the shared IR draws its calls from it (ir/output.py, three-level resolution). The requests of its source files are
read by calls.py (R-RQ-10..39): one Call fact per site that sends, with method, URL fragments (Literal / EnvRef / Param /
Unknown with its reason), file, line and start byte. Test code (#[cfg(test)], #[test]) is not read. HTTP clients
CodeScan does not read are FRAMEWORK_UNSUPPORTED (R-RQ-50). No Rust API (axum, actix) is listed: Rust services have no
Inventory rows (OOS-14). Every value passes through ir/sanitize before it is recorded; any failure is an issue.
"""

import re

from sade_code_worker.pyrs_sources import RUST_EXCLUDED, unsupported_dependencies
from sade_code_worker.scan.ir.facts import Ledger
from sade_code_worker.scan.ir.sanitize import clean_analysis, safe_env, safe_text
from sade_code_worker.scan.model import Analysis
from sade_code_worker.scan.node.detect import NodePackage
from sade_code_worker.scan.node.settings import _parse_env, resolve_services

from .calls import Crate as CrateCode, Source
from .cargo import Crate, binary_users, library_crate, reqwest_crates

__all__ = ["analyze_rust", "reqwest_crates", "service_node_id", "Crate"]

DOTENV_LOAD = re.compile(r"\bdotenvy?::(?:dotenv|from_filename|from_path)\b|\bdotenvy?::dotenv_override\b|"
                         r"read_to_string\(\s*\"\.env\"\s*\)")


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", value).strip("_")


def service_node_id(directory: str, name: str) -> str:
    return "service_" + _slug(directory + "_" + name)


def _failure(error: Exception) -> str:
    message = str(error).splitlines()[0][:200] if str(error) else ""
    return f"{type(error).__name__}: {safe_text(message)}"


def _sources(crate: Crate, crates: list[Crate], files: dict[str, str]) -> list[str]:
    """The .rs files of a crate: under its folder, not build output or tests, not a nested crate's."""
    found = []
    for path in sorted(files):
        if not path.endswith(".rs") or not (crate.directory == "." or path.startswith(crate.directory + "/")):
            continue
        if any(part in RUST_EXCLUDED for part in path.split("/")[:-1]):
            continue
        if any(other is not crate and other.directory != crate.directory and
               (crate.directory == "." or other.directory.startswith(crate.directory + "/")) and
               path.startswith(other.directory + "/") for other in crates):
            continue
        found.append(path)
    return found


def _read_crate(crate: Crate, crates: list[Crate], files: dict[str, str], settings, ledger: Ledger,
                flow_issues: list[dict]) -> None:
    """The requests of one crate's sources, as calls of the service `settings` (the crate's, or for a library crate
    one of the binary crates using it)."""
    flow_issues += [{"code": "REQWEST_NOTE", "at": "/edges", "detail": note} for note in crate.notes]
    sources = []
    for path in _sources(crate, crates, files):
        try:
            sources.append(Source(path, files[path]))
        except Exception as error:                 # noqa: BLE001 - one unreadable file, the others stay
            flow_issues.append({"code": "RUST_ANALYSIS_FAILED", "at": "/edges",
                                "detail": f"{path} could not be read and its requests are missing: "
                                          f"{_failure(error)}"})
    try:
        code = CrateCode(sources, crate.aliases, crate.directory, crate.name)
        own = {src.path for src in sources}
        code.elsewhere = [files[path].encode("utf-8", "replace") for path in sorted(files)
                          if path.endswith(".rs") and path not in own]
    except Exception as error:                     # noqa: BLE001 - the crate's declarations, its calls missing
        flow_issues.append({"code": "RUST_ANALYSIS_FAILED", "at": "/edges",
                            "detail": f"Rust analysis of {crate.manifest} failed and its requests are missing: "
                                      f"{_failure(error)}"})
        return
    for src in sources:
        if src.root.has_error:
            flow_issues.append({"code": "RUST_PARSE", "at": "/edges",
                                "detail": f"{src.path} has syntax the parser could not read in part; requests in it "
                                          "may be missing"})
        try:
            code.requests(src, settings.name, ledger, flow_issues)
        except Exception as error:                 # noqa: BLE001 - one file's reader bug, the others stay
            flow_issues.append({"code": "RUST_ANALYSIS_FAILED", "at": "/edges",
                                "detail": f"Rust analysis of {src.path} failed and its requests are missing: "
                                          f"{_failure(error)}"})
    if code.blocking_used and "blocking" not in crate.features:
        flow_issues.append({"code": "REQWEST_NOTE", "at": "/edges",
                            "detail": f"{crate.manifest} uses reqwest::blocking without the blocking feature; "
                                      "its blocking requests are read as written"})


def analyze_rust(files: dict[str, str], compose, *, scan_root: str | None = None,
                 taken_names: set[str] | frozenset = frozenset(), compose_issues: bool = True) -> Analysis:
    files = dict(sorted(files.items()))                # the same repository gives the same output, whatever reader
    notes: list[str] = []
    crates = reqwest_crates(files, scan_root, notes)
    inventory_issues: list[dict] = [{"code": "FRAMEWORK_UNSUPPORTED", "at": "/apis",
                                     "detail": f"{found['name']} is a dependency of {found['manifest']} "
                                               f"({found['manifest']}:{found['line']}); its APIs are not listed"}
                                    for found in unsupported_dependencies(files, scan_root, "rust-server")]
    flow_issues: list[dict] = list(compose.issues) if compose_issues else []
    flow_issues += [{"code": "REQWEST_NOTE", "at": "/edges", "detail": note} for note in notes]
    flow_issues += [{"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges",
                     "detail": f"{found['name']} is a dependency of {found['manifest']} "
                               f"({found['manifest']}:{found['line']}); its HTTP calls are not listed"}
                    for found in unsupported_dependencies(files, scan_root, "rust")]
    flow_issues += [{"code": "FRAMEWORK_UNSUPPORTED", "at": "/edges",
                     "detail": f"{found['name']} is a dependency of {found['manifest']} "
                               f"({found['manifest']}:{found['line']}); its database calls are not listed"}
                    for found in unsupported_dependencies(files, scan_root, "rust-db")]
    # a library crate is no service: its requests are made by the binary crates depending on it (by path)
    units: dict[str, tuple[Crate, list[Crate]]] = {}  # service folder -> (its binary crate, the crates read for it)
    for crate in crates:
        if not library_crate(files, crate):
            units.setdefault(crate.directory, (crate, []))[1].append(crate)
    for crate in crates:
        if library_crate(files, crate):
            users = binary_users(files, scan_root, crate)
            if not users:
                flow_issues.append({"code": "RUST_LIBRARY_UNUSED", "at": "/edges",
                                    "detail": f"{crate.manifest} is a library crate no binary crate of the scan "
                                              "depends on by path; its requests are not given to a service"})
            for user in users:
                units.setdefault(user.directory, (user, []))[1].append(crate)
    units = dict(sorted(units.items()))
    packages = [NodePackage(unit.directory, unit.manifest, {"name": unit.name} if unit.name else {})
                for unit, _ in units.values()]
    services = resolve_services(packages, files, compose, None, scan_root, taken_names, suffix="-rust")
    ledger = Ledger()
    nodes: dict[str, dict] = {}
    read: set[str] = set()
    for unit, readers in units.values():
        settings = services[unit.directory]
        # the crate's own .env, when its code loads it (dotenvy / dotenv, or reads ".env" itself), as for Node.js and
        # FastAPI: deployment values first, the file's next; an example file (.env.example) is never used
        dotenv = ".env" if unit.directory == "." else f"{unit.directory}/.env"
        if dotenv in files and any(DOTENV_LOAD.search(files[path]) for path in _sources(unit, crates, files)):
            for key, item in _parse_env(dotenv, files[dotenv]).items():
                settings.env.setdefault(key, item)
        ledger.config(settings.name, "name", settings.name)
        ledger.config(settings.name, "language", "rust")
        ledger.config(settings.name, "directory", unit.directory)
        if settings.compose is not None:
            ledger.config(settings.name, "host", settings.compose.key)
        for port in settings.ports or []:
            ledger.config(settings.name, "port", port)
        for key, value in safe_env(settings.env).items():
            ledger.config(settings.name, key, value)
        evidence = settings.name_source if settings.name_source and settings.name_source.get("file") else \
            {"file": unit.manifest, "line": unit.name_line}
        nodes.setdefault(service_node_id(unit.directory, settings.name),
                         {"kind": "service", "name": settings.name, "evidence": [evidence]})
        for crate in readers:
            if crate.directory in read:
                # a library read again for another service: its requests are that service's too, its issues once
                before = list(flow_issues)
                _read_crate(crate, crates, files, settings, ledger, flow_issues)
                flow_issues[:] = before + [issue for issue in flow_issues[len(before):] if issue not in before]
            else:
                read.add(crate.directory)
                _read_crate(crate, crates, files, settings, ledger, flow_issues)
        if settings.name_taken is not None:
            inventory_issues.append({"code": "SERVICE_NAME_FALLBACK", "at": "/apis",
                                     "detail": f"Another service of the scan is already named {settings.name_taken}; "
                                               f"using the folder path {settings.name} for the crate in "
                                               f"{unit.directory}"})
    analysis = Analysis([], {}, nodes, [], inventory_issues, flow_issues)
    analysis.ir_ledger = ledger
    clean_analysis(analysis, files)
    return analysis
