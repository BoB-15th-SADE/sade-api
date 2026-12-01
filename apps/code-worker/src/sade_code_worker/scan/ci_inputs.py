"""Read compiler evidence independently for each selected build module."""

import base64
import binascii
import json
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from sade_common.ci_symbols import uses_module_source_manifest
from sade_code_worker.github_source_reader import BUILD_EVIDENCE_FILE, CI_INPUT_FILE, SourceSnapshot


@dataclass(frozen=True)
class CompilerInput:
    build: dict
    manifest: dict
    attachments: dict[str, bytes]
    reused: bool

    def verification_snapshot(self, snapshot: SourceSnapshot) -> SourceSnapshot:
        # The reader proved identical build inputs. Keep the report's original build identity
        # while verifying file hashes and callsites against the current snapshot.
        return replace(snapshot, commit=self.build["commit"]) if self.reused else snapshot


def read_compiler_inputs(snapshot: SourceSnapshot, requested_build: dict | None
                         ) -> tuple[tuple[CompilerInput, ...], dict | None, set[str]]:
    grouped = defaultdict(list)
    problems = set()
    pinned_module = (requested_build or {}).get("module", snapshot.scan_root or ".")
    for path in sorted(snapshot.files):
        if PurePosixPath(path).name != CI_INPUT_FILE:
            continue
        try:
            body = json.loads(snapshot.files[path])
            build, manifest, encoded = body["build"], body["ci"]["manifest"], body["ci"].get("attachments") or {}
            if not isinstance(build, dict) or not isinstance(manifest, dict) or not isinstance(encoded, dict):
                raise ValueError
            module, commit = build["module"], build["commit"]
            if (not isinstance(module, str) or (module != "." and not all(
                    re.fullmatch(r"[A-Za-z0-9_.-]+", part) and part not in {".", ".."} for part in module.split("/")))
                    or not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit)):
                raise ValueError
            indexed = path.startswith(".sade-ci/modules/")
            reused = commit != snapshot.commit
            if indexed or reused:
                directory = f".sade-ci/modules/{module}"
                if (path != f"{directory}/{CI_INPUT_FILE}"
                        or snapshot.verified_build_modules.get(f"{directory}/{BUILD_EVIDENCE_FILE}") != module
                        or (reused and not uses_module_source_manifest(manifest, module))):
                    raise ValueError
            if snapshot.scan_root and not (module == snapshot.scan_root or module.startswith(snapshot.scan_root + "/")):
                continue
            pinned = requested_build is not None and pinned_module == module
            effective_build = requested_build if pinned else build
            attachments = {ref: base64.b64decode(value, validate=True) for ref, value in encoded.items()}
        except (ValueError, KeyError, TypeError, AttributeError, binascii.Error, RecursionError):
            problems.add("ci_input_invalid")
            continue
        grouped[module].append(CompilerInput(effective_build, manifest, attachments, reused and not pinned))
    if any(len(records) > 1 for records in grouped.values()):
        problems.add("ci_input_ambiguous")
    inputs = tuple(records[0] for module, records in sorted(grouped.items()) if len(records) == 1)
    selected_build = requested_build
    if selected_build is None and len(inputs) == 1 and not inputs[0].reused:
        selected_build = inputs[0].build
    return inputs, selected_build, problems
