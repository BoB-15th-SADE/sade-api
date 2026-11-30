"""An application's external configuration repository (a Spring Cloud Config git backend), read with the app (A8).

The scan request names it as config: {repo, ref, path}. Its yml / yaml / properties files under `path` are read at one
commit (ref pinned) through the same GitHub connection and size limit, and placed in the snapshot under
EXTERNAL_CONFIG_PREFIX so they never collide with the application's own paths. spring_config reads them as the
remote configuration of the service each one names. A repository that cannot be read does not fail the scan:
CONFIG_REPO_UNREADABLE says so and the application's own settings are used.
"""

import re
from dataclasses import replace

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan.spring_boot.spring_config import EXTERNAL_CONFIG_PREFIX

SUFFIXES = (".yml", ".yaml", ".properties")


def attach_config_repository(reader, snapshot: SourceSnapshot, config: dict) -> SourceSnapshot:
    repo, ref = str(config["repo"]), str(config.get("ref") or "main")
    path = str(config.get("path") or "").strip("/")
    source = {"repo": repo, "ref": ref, **({"path": path} if path else {})}
    try:
        commit = ref.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", ref) else reader.resolve_branch(repo, ref)
        read = reader.read(repo, commit, path or None,
                           only=lambda name: name.lower().endswith(SUFFIXES) and (not path or name.startswith(path + "/")))
    except Exception as error:           # no access, no repository, no such ref: the scan goes on without it
        issue = {"code": "CONFIG_REPO_UNREADABLE", "at": "/repo/config_source",
                 "detail": f"Configuration repository {repo} at {ref} could not be read ({type(error).__name__}); "
                           "only the application repository's settings are used"}
        return replace(snapshot, issues=[*snapshot.issues, issue],
                       config_source={**source, "commit": None, "readable": False})
    files = {EXTERNAL_CONFIG_PREFIX + (name[len(path) + 1:] if path else name): text for name, text in read.files.items()}
    issues = [*snapshot.issues, *read.issues]
    if not files:
        issues.append({"code": "CONFIG_REPO_UNREADABLE", "at": "/repo/config_source",
                       "detail": f"Configuration repository {repo} at {commit[:12]} has no yml / yaml / properties file"
                                 + (f" under {path}" if path else "") + "; only the application repository's settings are used"})
    return replace(snapshot, files={**snapshot.files, **files}, issues=issues,
                   config_source={**source, "commit": commit, "readable": bool(files)})
