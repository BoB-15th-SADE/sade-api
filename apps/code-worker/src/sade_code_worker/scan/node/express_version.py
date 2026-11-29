"""Resolve the Express version for each importing workspace from files in the scanned commit."""

import json
import re
from pathlib import PurePosixPath

import yaml


def _major(version):
    match = re.fullmatch(r"([45])\.\d+\.\d+(?:[-+][\w.+-]+)?(?:\([^)]*\))*", str(version))
    return int(match[1]) if match else None


def _npm(doc, importer, package):
    packages = doc.get("packages")
    if isinstance(packages, dict):
        for directory in (importer, *importer.parents):
            key = str(directory / "node_modules" / package)
            if key in packages:
                return (packages[key] or {}).get("version")
    elif importer == PurePosixPath("."):
        return (doc.get("dependencies", {}).get(package) or {}).get("version")
    return None


def _yarn(source, selector, package):
    # Both Yarn classic and Berry use resolution blocks keyed by one or more dependency descriptors.
    descriptors = {package + "@" + selector, package + "@npm:" + selector}
    chosen = False
    for line in source.splitlines():
        if line and not line[0].isspace():
            chosen = bool(descriptors & {s.strip().strip('"\'') for s in line.rstrip(":").strip('"\'').split(",")})
        elif chosen and (match := re.match(r"""\s+version(?::|\s)\s*["']?([^"'\s]+)""", line)):
            return match[1]
    return None


def package_versions(files, package, normalize):
    result = {}
    for name, source in files.items():
        manifest = PurePosixPath(name)
        if manifest.name != "package.json":
            continue
        try:
            deps = json.loads(source).get("dependencies") or {}
        except (ValueError, AttributeError):
            continue
        selector = deps.get(package) if isinstance(deps, dict) else None
        if not isinstance(selector, str):
            continue
        version = normalize(selector)
        for parent in manifest.parents:
            locks = [n for n in ("npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock")
                     if str(parent / n) in files]
            if not locks:
                continue
            candidates = set()
            for lock in locks:
                contents = files[str(parent / lock)]
                importer = manifest.parent.relative_to(parent)
                try:
                    if lock == "yarn.lock":
                        resolved = _yarn(contents, selector, package)
                    elif lock == "pnpm-lock.yaml":
                        doc = yaml.safe_load(contents) or {}
                        spec = doc.get("importers", {".": doc}).get(str(importer), {}).get("dependencies", {}).get(package)
                        resolved = spec.get("version") if isinstance(spec, dict) else spec
                    else:
                        resolved = _npm(json.loads(contents), importer, package)
                except (ValueError, AttributeError, TypeError, yaml.YAMLError):
                    resolved = None
                candidates.add(normalize(resolved))
            version = candidates.pop() if len(candidates) == 1 else None
            break
        if version:
            result[str(manifest.parent)] = version
    return result


def versions(files):
    return package_versions(files, "express", _major)
