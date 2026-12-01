"""Measure call resolution of the code scan on local checkouts (A5): how many call sites the API traversal follows,
links to HTTP / databases, leaves to libraries, or cannot resolve.

    python -m sade_code_worker.devtools.call_coverage DIR [DIR ...] [--json OUT]

Each DIR is scanned like a repository snapshot (files read as text; .git, node_modules, build output skipped). A call
site counts once, with the best outcome any API traversal gave it (call_probe.py lists the outcomes). Nothing in a
DIR is run.
"""

import argparse
import json
from pathlib import Path

from sade_code_worker import php_sources
from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import call_probe, scan_snapshot

SKIP = {".git", "node_modules", "target", "build", "dist", ".gradle", ".idea", "out", "coverage", ".next"}
ORDER = ("sink", "followed", "several", "generated", "library", "ambiguous", "not_found", "unresolved", "type_unknown")
UNRESOLVED = ("ambiguous", "not_found", "unresolved", "type_unknown")
MAX_BYTES = 1_000_000


def read_dir(root: Path) -> dict[str, str]:
    files = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in SKIP for part in relative.parts) or not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        try:
            files[relative.as_posix()] = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
    return files


def scan_with_sites(root: Path) -> tuple[dict, dict[tuple, str]]:
    """(scan artifacts, {(language, file, line, call text): best outcome}) for one checkout."""
    sites: dict[tuple, str] = {}

    def probe(language, outcome, file, line, text):
        key = (language, file, line, text)
        if key not in sites or ORDER.index(outcome) < ORDER.index(sites[key]):
            sites[key] = outcome

    call_probe.PROBE = probe
    try:
        files = read_dir(root)
        php: set[str] = set()          # the PHP files a repository scan reads in its PHP phase (php_sources)
        php_issues = php_sources.plan(sorted(files), None, lambda path: php.add(path) or files[path])
        snapshot = SourceSnapshot(f"local/{root.name}", f"https://example.invalid/{root.name}", "0" * 40, None, files,
                                  php_paths=frozenset(php), php_issues=php_issues)
        artifacts = scan_snapshot(snapshot, f"measure-{root.name}")
    finally:
        call_probe.PROBE = None
    return artifacts, sites


def measure(root: Path, scanned: tuple[dict, dict] | None = None) -> dict:
    artifacts, sites = scanned or scan_with_sites(root)
    counts: dict[str, dict[str, int]] = {}
    for (language, *_), outcome in sites.items():
        counts.setdefault(language, dict.fromkeys(ORDER, 0))[outcome] += 1
    report = {"project": root.name, "apis": len(artifacts["code_inventory.json"]["apis"]), "languages": {}}
    for language, by_outcome in sorted(counts.items()):
        total = sum(by_outcome.values())
        unresolved = sum(by_outcome[name] for name in UNRESOLVED)
        report["languages"][language] = {**by_outcome, "total": total, "unresolved_total": unresolved,
                                         "unresolved_rate": round(unresolved / total, 4) if total else 0.0}
    report["unresolved_sites"] = sorted(f"{outcome} {file}:{line} {text}" for (_, file, line, text), outcome in sites.items()
                                        if outcome in UNRESOLVED)
    return report


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dirs", nargs="+", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    reports = [measure(directory) for directory in args.dirs]
    print(f"{'project':48} {'lang':5} {'apis':>5} " + " ".join(f"{name[:9]:>9}" for name in ORDER) + f" {'total':>6} {'unres%':>7}")
    for report in reports:
        for language, row in report["languages"].items():
            print(f"{report['project'][:48]:48} {language:5} {report['apis']:>5} "
                  + " ".join(f"{row[name]:>9}" for name in ORDER) + f" {row['total']:>6} {100 * row['unresolved_rate']:>6.1f}%")
    if args.json:
        args.json.write_text(json.dumps(reports, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
