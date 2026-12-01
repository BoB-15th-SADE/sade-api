"""Ground truth of Next.js App Router APIs, independent of SADE: (method, URL path) from app/**/route.* files.

Rules (Next.js docs): the folder path under app/ is the URL; (group) folders and @slot folders are left out; a folder
starting with _ is private (not routed); [x] -> {x}, [...x] -> {x}, [[...x]] -> {x}; src/app is the same as app;
next.config basePath is prefixed. Methods are the exported names GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS:
`export (async) function M`, `export const M =`, `export { a as M }`, `export const { M } =`. Comments are removed
first. pages/api is not covered here (its methods depend on req.method branches: checked by reading the code).

usage: python truth_routes.py <repos dir> <out dir>
"""
import json
import os
import re
import sys
from pathlib import Path

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
SKIP = {".git", "node_modules", ".next", "dist", "build", "coverage", ".turbo"}


def strip_comments(src):
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"(?m)(^|[^:\"'`])//.*$", r"\1", src)


def methods(src):
    src = strip_comments(src)
    found = set(re.findall(r"export\s+(?:async\s+)?function\s+(\w+)", src))
    found |= set(re.findall(r"export\s+(?:const|let|var)\s+(\w+)\s*[:=]", src))
    for group in re.findall(r"export\s+(?:const|let|var)\s*\{([^}]*)\}\s*=", src):
        found |= {item.split(":")[-1].strip() for item in group.split(",")}
    for group in re.findall(r"export\s*\{([^}]*)\}", src):
        found |= {item.split(" as ")[-1].strip() for item in group.split(",")}
    return sorted(m for m in found if m in METHODS)


def url(segments):
    out = []
    for s in segments:
        if s.startswith("(") and s.endswith(")") or s.startswith("@"):
            continue
        m = re.fullmatch(r"\[\[\.\.\.(.+)\]\]|\[\.\.\.(.+)\]|\[(.+)\]", s)
        out.append("{" + next(g for g in m.groups() if g) + "}" if m else s)
    return "/" + "/".join(out)


def base_path(root):
    for name in ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs"):
        p = root / name
        if p.is_file():
            m = re.search(r"""\bbasePath\s*:\s*['"`]([^'"`$]*)['"`]""", strip_comments(p.read_text("utf-8", "replace")))
            if m and m.group(1) not in ("", "/"):
                return m.group(1).rstrip("/")
    return ""


def main():
    repos, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(exist_ok=True)
    for repo in sorted(p for p in repos.iterdir() if p.is_dir()):
        rows = []
        for d, ds, fs in os.walk(repo):
            ds[:] = [x for x in ds if x not in SKIP]
            for f in fs:
                if not re.fullmatch(r"route\.(?:[cm]?[jt]sx?)", f):
                    continue
                rel = (Path(d) / f).relative_to(repo).as_posix()
                parts = rel.split("/")
                # the app/ folder of a Next.js package: its package.json (beside app/ or src/app/) depends on next
                i, app_root = None, None
                for k, part in enumerate(parts[:-1]):
                    if part != "app":
                        continue
                    candidate = repo / "/".join(parts[:k - 1 if k and parts[k - 1] == "src" else k])
                    manifest = candidate / "package.json"
                    if manifest.is_file() and '"next"' in manifest.read_text("utf-8", "replace"):
                        i, app_root = k, candidate
                        break
                if i is None:
                    continue
                segments = parts[i + 1:-1]
                if any(s.startswith("_") for s in segments):
                    continue                     # private folder
                path = base_path(app_root) + url(segments)
                for m in methods((Path(d) / f).read_text("utf-8", "replace")):
                    rows.append({"method": m, "path": path.rstrip("/") or "/", "file": rel})
        if rows:
            (out / f"{repo.name}.json").write_text(json.dumps(sorted(rows, key=lambda r: (r["path"], r["method"])),
                                                              ensure_ascii=False, indent=1), "utf-8")
            print(repo.name, len(rows))


if __name__ == "__main__":
    main()
