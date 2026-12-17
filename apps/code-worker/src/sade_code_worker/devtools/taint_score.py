"""Run the pinned SADE DataFlowBench/SecuriBench adapter on a clean revision.

python -m sade_code_worker.devtools.taint_score INPUT_DIR NEW_DIR [--previous OLD_DIR]
INPUT_DIR is the extracted SADE-taint-evaluation bundle. Its source manifest,
adapter and audit are pinned below. Results are never written to the inputs.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PINS = {
    "evaluate.py": "82d698559e22b99c55db990b7c4d76b4eba6f7e930dd61ee16f8da216f5a6ffc",
    "audit.py": "a91e04b0c3ea56067c2959e93ad77707c653f9870bf2f783c85d092e135b0a3a",
    "inputs.json": "cb78fbff2e0a8844add28b9b341ae11d85a0f43984f4035da1f07088bd73a7e5",
}


def score(rows):
    done = [r for r in rows if r["status"] == "complete"]
    tp = sum(r["expected"] == r["reported"] == "1" for r in done)
    wrong = sum(r["expected"] != r["reported"] for r in done)
    return dict(total=len(rows), completed=len(done), correct=len(done) - wrong,
                coverage=round(100 * len(done) / len(rows), 2) if rows else None,
                f1=round(200 * tp / (2 * tp + wrong), 2) if tp + wrong else None,
                positive_hits=sum(r["expected"] == r["reported"] == "1" for r in rows),
                negative_alerts=sum(r["expected"] == "0" and r["reported"] == "1" for r in rows))


def compare(before, after):
    changes = []
    for old, new in zip(before, after, strict=True):
        if any(old.get(k) != new.get(k) for k in ("suite", "language", "case", "sites", "expected")):
            raise ValueError("Different probes or ground truth")
        if any(old[k] != new[k] for k in ("status", "reported")):
            changes.append(dict(new, previous_status=old["status"], previous_reported=old["reported"]))
    return changes


def read(path):
    with (path / "results.csv").open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inputs", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--previous", type=Path)
    args = p.parse_args()
    root = Path(__file__).resolve().parents[5]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    args.out.mkdir(parents=True)
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for name, digest in PINS.items():
            data = (args.inputs / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Unexpected input {name}")
            (folder / name).write_bytes(data)
        (folder / "sources").symlink_to((args.inputs / "sources").resolve(), target_is_directory=True)
        command = "import evaluate as e; e.REV[e.SADE] = %r; e.measure()" % revision
        with (args.out / "run.log").open("w") as log:
            subprocess.run([sys.executable, "-c", command], cwd=folder, check=True, stdout=log,
                           env=dict(os.environ, SADE_ROOT=str(root), PYTHONHASHSEED="0", PYTHONOPTIMIZE="0"))
        for file in [*folder.glob("*.csv"), folder / "scans.json"]:
            shutil.copy(file, args.out)
    rows = read(args.out)
    scores = {s: score([r for r in rows if r["suite"] == s]) for s in ("DFB", "SBM")}
    if args.previous:
        changes = compare(read(args.previous), rows)
        (args.out / "changes.json").write_text(json.dumps(changes, indent=2))
    result = dict(commit=revision, seconds=round(time.monotonic() - start, 2), **scores)
    (args.out / "stage.json").write_text(json.dumps(result, indent=2))
    print(result)


if __name__ == "__main__":
    main()
