"""Cargo manifests and lock files (clients_db.md D.1, R-RQ-01..06): the crates that depend on reqwest at run time, the
names their code calls it by, its features and the version Cargo.lock pins.

A dependency counts in [dependencies] and [target.'cfg(..)'.dependencies], under its own name or renamed
(`http_client = { package = "reqwest" }`), written there or inherited from the workspace (`reqwest.workspace = true`:
the package and features of [workspace.dependencies] join the member's). Only in [dev-dependencies] /
[build-dependencies] it is no production dependency (R-RQ-05). Notes (version outside 0.12, several locked versions, a
manifest that is not TOML) become REQWEST_NOTE issues: the calls are still read, the scan says what is not certain.
An optional or target-only reqwest is read like any other and adds no note: nothing of it is left unread.
"""

import posixpath
import re
import tomllib
from dataclasses import dataclass, field

from sade_code_worker.pyrs_sources import REQWEST, RUST_EXCLUDED, rust_users
from sade_code_worker.scan.ir.sanitize import safe_text

SPEC = (0, 12)


@dataclass
class Crate:
    directory: str
    manifest: str
    name: str | None = None
    name_line: int = 1
    aliases: set[str] = field(default_factory=lambda: {"reqwest"})     # names the code calls reqwest by
    features: set[str] = field(default_factory=set)
    version: str | None = None                                          # Cargo.lock's, else the requirement
    notes: list[str] = field(default_factory=list)


def _toml(text: str | None, path: str = "", notes: list | None = None) -> dict:
    """The parsed file ({} when absent); a file that is not TOML adds a note naming it (never a silent {})."""
    try:
        return tomllib.loads(text) if text else {}
    except tomllib.TOMLDecodeError as error:
        if notes is not None:
            notes.append(f"{path} is not valid TOML ({safe_text(str(error).splitlines()[0][:120])}); what it declares "
                         "for reqwest is not read")
        return {}


def _up(directory: str):
    """directory, its parent, ... up to the repository root ".". """
    while True:
        yield directory
        if directory == ".":
            return
        directory = posixpath.dirname(directory) or "."


def _at(directory: str, name: str) -> str:
    return name if directory == "." else f"{directory}/{name}"


def _workspace(files: dict[str, str], directory: str, notes: list) -> dict:
    """[workspace.dependencies] of the nearest manifest at or above `directory` that declares a [workspace]."""
    for folder in _up(directory):
        path = _at(folder, "Cargo.toml")
        before = len(notes)
        data = _toml(files.get(path), path, notes if folder != directory else None)
        if len(notes) > before:
            return {}                                  # it may be the workspace root: nothing above it is taken
        if isinstance(data.get("workspace"), dict):
            dependencies = data["workspace"].get("dependencies")
            return dependencies if isinstance(dependencies, dict) else {}
    return {}


def library_crate(files: dict[str, str], crate: Crate) -> bool:
    """A crate that builds no binary (src/lib.rs or [lib]; no src/main.rs, src/bin/*.rs or [[bin]]): a library the
    services using it run, not a service."""
    data = _toml(files.get(crate.manifest))
    base = "" if crate.directory == "." else crate.directory + "/"
    if data.get("bin") or base + "src/main.rs" in files or any(
            path.startswith(base + "src/bin/") and path.endswith(".rs") for path in files):
        return False
    return isinstance(data.get("lib"), dict) or base + "src/lib.rs" in files


def binary_users(files: dict[str, str], scan_root: str | None, library: Crate) -> list[Crate]:
    """The binary crates of the scan that depend by path on `library`, directly or through other crates."""
    manifests = {path: text for path, text in files.items() if posixpath.basename(path) == "Cargo.toml"
                 and not (scan_root and not path.startswith(scan_root.rstrip("/") + "/"))
                 and not any(part in RUST_EXCLUDED for part in path.split("/")[:-1])}
    found = []
    for directory in sorted(rust_users(manifests, {library.directory})):
        path = _at(directory, "Cargo.toml")
        name = _toml(manifests[path]).get("package", {}).get("name")
        crate = Crate(directory, path, name if isinstance(name, str) and name.strip() else None)
        match = re.search(r"(?m)^\s*name\s*=", manifests[path])
        crate.name_line = manifests[path].count("\n", 0, match.start()) + 1 if match else 1
        if not library_crate(files, crate):
            found.append(crate)
    return found


def _tables(data: dict):
    """(dependency table, target cfg or None) of the run-time dependency tables."""
    yield data.get("dependencies"), None
    targets = data.get("target")
    for cfg, spec in (targets.items() if isinstance(targets, dict) else ()):
        if isinstance(spec, dict):
            yield spec.get("dependencies"), cfg


def _locked(files: dict[str, str], directory: str, name: str | None) -> tuple[str | None, str | None]:
    """(version, note) of reqwest in the nearest Cargo.lock; with several versions, the one this crate's entry lists
    (R-RQ-06)."""
    path = next((path for path in (_at(folder, "Cargo.lock") for folder in _up(directory)) if path in files), None)
    if path is None:
        return None, None
    notes: list = []
    packages = [item for item in _toml(files[path], path, notes).get("package") or [] if isinstance(item, dict)]
    if notes:
        return None, notes[0]
    versions = sorted({item.get("version") for item in packages
                       if item.get("name") == "reqwest" and isinstance(item.get("version"), str)})
    if len(versions) <= 1:
        return (versions[0] if versions else None), None
    # the crate itself: a workspace member has no `source`; a registry crate of the same name has one
    own = [item for item in packages if item.get("name") == name and "source" not in item]
    for dependency in (own[0].get("dependencies") or [] if len(own) == 1 else []):
        parts = str(dependency).split()
        if parts and parts[0] == "reqwest" and len(parts) > 1 and parts[1] in versions:
            return parts[1], None
    return None, (f"Cargo.lock lists reqwest {', '.join(versions)}; which one {name or directory} uses is not known")


def reqwest_crates(files: dict[str, str], scan_root: str | None, notes: list | None = None) -> list[Crate]:
    """Crates whose Cargo.toml depends on reqwest at run time (a workspace's own manifest included when it has a
    [package]). `notes` takes what is not known about a crate that is not taken for a reqwest one (a member inheriting
    from a workspace root that is not TOML, where neither names reqwest)."""
    crates = []
    for path, text in sorted(files.items()):
        named = bool(REQWEST.search(text))
        if posixpath.basename(path) != "Cargo.toml" or not (named or "workspace" in text):
            continue                                   # `http = { workspace = true }` may be a renamed reqwest
        if scan_root and not path.startswith(scan_root.rstrip("/") + "/"):
            continue
        if any(part in RUST_EXCLUDED for part in path.split("/")[:-1]):
            continue
        directory = posixpath.dirname(path) or "."
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            if not named:
                continue                               # names no reqwest, and Cargo cannot build it either
            # the line filter names reqwest: read the crate, say what is not known
            crates.append(Crate(directory, path, notes=[
                f"{path} is not valid TOML ({safe_text(str(error).splitlines()[0][:120])}); reqwest is taken as a "
                "dependency, its version, features and renames are not known"]))
            continue
        package = data.get("package") if isinstance(data.get("package"), dict) else None
        if package is None:
            continue                                   # a workspace root only shares versions
        workspace_notes: list = []
        inherited_from = _workspace(files, directory, workspace_notes)
        found = []
        for table, target in _tables(data):
            for key, spec in (table.items() if isinstance(table, dict) else ()):
                inherited = inherited_from.get(key) if isinstance(spec, dict) and spec.get("workspace") is True \
                    else None
                real = (spec.get("package") if isinstance(spec, dict) else None) or \
                    (inherited.get("package") if isinstance(inherited, dict) else None) or key
                if real == "reqwest":
                    found.append((key, spec, inherited, target))
        inherits = any(isinstance(spec, dict) and spec.get("workspace") is True
                       for table, _ in _tables(data) for spec in (table.values() if isinstance(table, dict) else ()))
        if not found and workspace_notes and inherits and not (named or any(
                REQWEST.search(files.get(_at(folder, "Cargo.toml")) or "") for folder in _up(directory))):
            if notes is not None:                      # nothing says reqwest: no service is made, the note stays
                notes += [f"{path}: {note}" for note in workspace_notes]
            continue
        if not found and not (workspace_notes and inherits):
            continue                                   # only a dev- or build-dependency (R-RQ-05)
        name = package.get("name")
        crate = Crate(directory, path, name if isinstance(name, str) and name.strip() else None,
                      notes=list(workspace_notes) if inherits else [])
        match = re.search(r"(?m)^\s*name\s*=", text)
        crate.name_line = text.count("\n", 0, match.start()) + 1 if match else 1
        requirement = None
        for key, spec, inherited, target in found:
            crate.aliases.add(key.replace("-", "_"))
            for source in (spec, inherited):
                if isinstance(source, str):
                    requirement = requirement or source
                elif isinstance(source, dict):
                    crate.features |= {item for item in source.get("features") or [] if isinstance(item, str)}
                    if isinstance(source.get("version"), str):
                        requirement = requirement or source["version"]
            # optional = true or a [target.'cfg(..)'] table: nothing is left unread, so no note and no partial
            # (user decision 2026-12-07; clients_db.md D.1 correction)
        crate.version, note = _locked(files, directory, crate.name)
        crate.notes += [note] if note else []
        crate.version = crate.version or requirement
        version = re.match(r"\s*[\^~=]?\s*(\d+)\.(\d+)", crate.version or "")
        if version and (int(version[1]), int(version[2])) != SPEC:
            crate.notes.append(f"reqwest {safe_text(crate.version)[:40]} of {path} is outside 0.12 spec; its calls are "
                               "read by the 0.12 rules")
        crates.append(crate)
    return crates
