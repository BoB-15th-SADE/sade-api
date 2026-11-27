"""Mapper inputs from a folder of team-schema files (step 3a; staging tables replace this in 3b).

Contract names and folder names (missing files are missing inputs; a missing or empty folder means no
code and no specs, step 3e):

    | file in the folder                   | source | contract name                                       |
    |--------------------------------------|--------|-----------------------------------------------------|
    | code_inventory.json                  | code   | code_inventory.json                                 |
    | code_flow.json                       | code   | code_flow.json                                      |
    | OpenAPI/{service}.json               | code   | OpenAPI/{service}.json                              |
    | openapi_generated_{service}.json     | code   | mapper name for OpenAPI/{service}.json (still read) |
    | log_inventory.json                   | log    | log_inventory.json                                  |
    | log_flow.json                        | log    | log_flow.json                                       |
    | sensitive_code.json                  | code   | none: staging.sensitive_result only (mapper name)   |
    | spec_upload_{service}.json           | spec   | none: staging.openapi_spec `upload` (mapper name)   |
    | sensitive_spec_{service}.json        | spec   | none: staging.sensitive_result only (mapper name)   |
    | path_counts.json                     | log    | none: role 4's ClickHouse count (mapper name)       |

The same service under both OpenAPI/ and openapi_generated_ fails the run: neither file is picked.
`path_counts.json` is {"<service> <method> <path_key>": {"exact", "other"}}.
Settings are not read from the folder: they come from ops.settings. With logs from staging (`--logs staging`),
the log files above are not read either. Every file that is not read
(settings.json included) is logged, so a file with an unexpected name is not dropped silently.
"""

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .model import CountCallsByPath, Json, MappingInputs, SpecUpload

log = logging.getLogger("sade_analysis_worker.mapping")

SPEC_PREFIX = "spec_upload_"
SENSITIVE_SPEC_PREFIX = "sensitive_spec_"
GENERATED_PREFIX = "openapi_generated_"
GENERATED_DIR = "OpenAPI"


@dataclass(frozen=True)
class FolderInputs:
    inputs: MappingInputs
    count_calls_by_path: CountCallsByPath | None
    used: Json  # result.run.inputs of the sources found: {"code"|"spec"|"log": {"files": [{"name", "sha256"}]}}
    log_window: Json | None  # log_inventory `sade.window`
    unread: list[str]  # files in the folder that were not read, relative paths


class FileCounts:
    """`count_calls_by_path` answered from path_counts.json."""

    def __init__(self, table: Mapping[str, Any]):
        self.table = table

    def __call__(self, *, service: str, method: str, path_key: str, exact_paths: Sequence[str], window: Mapping[str, Any]) -> Mapping[str, Any]:
        stored = self.table[f"{service} {method} {path_key}"]  # a missing entry fails the run (retryable)
        exact = stored.get("exact") or {}
        return {"exact": {p: exact[p] for p in exact_paths if p in exact}, "other": stored.get("other")}


def _generated_service(name: str) -> str | None:
    """Service of a code-generated spec file (relative posix path), or None."""
    if not name.endswith(".json"):
        return None
    if name.startswith(f"{GENERATED_DIR}/") and name.count("/") == 1:
        return name[len(GENERATED_DIR) + 1 : -len(".json")]
    if "/" not in name and name.startswith(GENERATED_PREFIX):
        return name[len(GENERATED_PREFIX) : -len(".json")]
    return None


def _source(name: str) -> str | None:
    if _generated_service(name) is not None:
        return "code"
    if "/" in name or not name.endswith(".json"):
        return None
    if name in ("code_inventory.json", "code_flow.json", "sensitive_code.json"):
        return "code"
    if name.startswith((SPEC_PREFIX, SENSITIVE_SPEC_PREFIX)):
        return "spec"
    if name in ("log_inventory.json", "log_flow.json", "path_counts.json"):
        return "log"
    return None


def read_folder(folder: Path | None, run_id: str, settings: Json, *, logs: bool = True) -> FolderInputs:
    """`logs=False` leaves the log files out (logs come from staging); they are then listed as not read.

    No folder, a missing folder or no input files give empty inputs: `used` is then {}.
    """
    if folder is not None and not folder.is_dir():
        log.warning("input folder %s does not exist: read as empty", folder)
    present = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()) if folder and folder.is_dir() else []
    names = [n for n in present if _source(n) and (logs or _source(n) != "log")]
    unread = [n for n in present if n not in names]
    if unread:
        log.warning("files in %s not read: %s", folder, ", ".join(unread))

    generated: dict[str, str] = {}
    for name in names:
        service = _generated_service(name)
        if service is None:
            continue
        if service in generated:
            raise ValueError(f"code-generated spec for {service!r} is in two files: {generated[service]} and {name}")
        generated[service] = name

    data: dict[str, Any] = {}
    used: dict[str, dict[str, list]] = {}
    for name in names:
        raw = (folder / name).read_bytes()
        data[name] = json.loads(raw)
        used.setdefault(_source(name), {"files": []})["files"].append({"name": name, "sha256": hashlib.sha256(raw).hexdigest()})

    for service, name in generated.items():
        title = (data[name].get("info") or {}).get("title")
        if title != service:
            log.warning("%s has info.title %r; the mapper matches the spec to a service by info.title", name, title)

    uploads = [
        SpecUpload(name[len(SPEC_PREFIX) : -len(".json")], document, data.get(f"{SENSITIVE_SPEC_PREFIX}{name[len(SPEC_PREFIX):]}"), input_ref="file:" + name)
        for name, document in data.items()
        if name.startswith(SPEC_PREFIX)
    ]
    log_inventory = data.get("log_inventory.json")
    inputs = MappingInputs(
        run_id=run_id,
        code_inventory=data.get("code_inventory.json"),
        code_flow=data.get("code_flow.json"),
        generated_specs=[data[name] for name in sorted(generated.values(), key=lambda n: _generated_service(n))],
        code_sensitive=data.get("sensitive_code.json"),
        spec_uploads=uploads,
        log_inventory=log_inventory,
        log_flow=data.get("log_flow.json"),
        settings=settings,
        code_input_ref="file:code_inventory.json" if "code_inventory.json" in data else None,
        code_flow_input_ref="file:code_flow.json" if "code_flow.json" in data else None,
        code_sensitive_input_ref="file:sensitive_code.json" if "sensitive_code.json" in data else None,
        log_input_ref="file:log_inventory.json" if log_inventory is not None else None,
    )
    counts = FileCounts(data["path_counts.json"]) if "path_counts.json" in data else None
    window = (log_inventory or {}).get("sade.window")
    return FolderInputs(inputs, counts, used, window, unread)
