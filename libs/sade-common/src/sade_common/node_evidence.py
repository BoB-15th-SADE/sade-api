"""Additional, opt-in fields on Node v3 reports. Legacy v3 producers omit them."""
import hashlib
import json
import re
from pathlib import PurePosixPath

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
SHA = re.compile("[a-f0-9]{64}")
PACKAGE = re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]{0,127}")
PACKAGE_VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", re.ASCII)
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}")
SEGMENT = re.compile(r"(?:[A-Za-z0-9._~-]|\{[A-Za-z_][A-Za-z0-9_.-]*\})+")


def scoped_artifact_name(base, report):
    """Stable on retry, unique across services, builds and deployment environments."""
    capture = report.get("capture", {})
    identity = [report["source"]["repo"].lower(), report["source"]["commit"], report["service"],
                report["build"]["build_id"], capture.get("environment"), capture.get("deployment_version")]
    suffix = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()[:32]
    return f"{base}--{report['service']}--{suffix}"


def valid_path(path):
    return isinstance(path, str) and len(path) <= 512 and (path == "/" or (
        path.startswith("/") and all(s not in {".", ".."} and SEGMENT.fullmatch(s)
                                     for s in path[1:].removesuffix("/").split("/"))))


def valid_capture(state, routes):
    if state == "not_collected":
        return routes is None
    return (state in ("complete", "partial") and isinstance(routes, list) and len(routes) <= 5000
            and all(isinstance(r, dict) and r.keys() == {"method", "path"} and isinstance(r["method"], str)
                    and r["method"] in METHODS and valid_path(r["path"]) for r in routes))


def valid_build_path(path):
    if not isinstance(path, str) or len(path) > 512:
        return False
    parameter = r"\[\[\.\.\.[\w-]+\]\]|\[(?:\.\.\.)?[\w-]+\]"
    return valid_path(re.sub(parameter, "{segment}", path))


def valid_file(path):
    return (isinstance(path, str) and len(path) <= 240 and re.fullmatch(r"[a-zA-Z0-9_./-]+", path)
            and not set(path.split("/")) & {"", "..", ".", "node_modules"}
            and PurePosixPath(path).suffix in {".js", ".mjs", ".cjs"})


def valid_identity(pkg):
    return (isinstance(pkg, dict) and pkg.keys() == {"name", "version", "entry", "mode", "sha256"}
            and isinstance(pkg["name"], str) and PACKAGE.fullmatch(pkg["name"])
            and isinstance(pkg["version"], str) and len(pkg["version"]) <= 200 and PACKAGE_VERSION.fullmatch(pkg["version"])
            and valid_file(pkg["entry"]) and pkg["mode"] in ("import", "require")
            and isinstance(pkg["sha256"], str) and SHA.fullmatch(pkg["sha256"]))


def implementation_digest(files):
    """Bind both the file names and the exact UTF-8 source bytes to the receipt."""
    h = hashlib.sha256()
    for path, content in sorted(files.items()):
        h.update(path.encode() + b"\0" + hashlib.sha256(content.encode()).digest())
    return h.hexdigest()


def valid_implementation(receipt):
    if not isinstance(receipt, dict) or receipt.keys() != {"package", "files"} or not valid_identity(receipt["package"]):
        return False
    files = receipt["files"]
    if not isinstance(files, dict) or not 0 < len(files) <= 40 or receipt["package"]["entry"] not in files:
        return False
    if not all(valid_file(k) and isinstance(v, str) for k, v in files.items()):
        return False
    try:
        sizes = [len(value.encode()) for value in files.values()]
    except UnicodeEncodeError:
        return False
    return max(sizes) <= 256_000 and sum(sizes) <= 1_000_000 and implementation_digest(files) == receipt["package"]["sha256"]
