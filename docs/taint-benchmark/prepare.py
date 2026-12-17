"""Build the pinned taint_score inputs from two extracted upstream source trees."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from sade_code_worker.devtools.taint_score import PINS


def inputs(dfb, sbm):
    for name in ("LICENSE", "LICENSE-DATA", "docs/scoring.md"):
        yield dfb, dfb / name
    for language in ("java", "kotlin", "python", "javascript", "typescript", "php"):
        for case in (dfb / "cases/taint" / language).glob("*/case.json"):
            yield dfb, case
            for name in json.loads(case.read_bytes())["fixture_files"]:
                if Path(name).name != name or name in {".", ".."}:
                    raise ValueError(f"Unexpected fixture path in {case}")
                yield dfb, case.parent / name
    yield sbm, sbm / "LICENSE"
    for source in (sbm / "src/securibench/micro").rglob("*.java"):
        yield sbm, source


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dfb", type=Path)
    p.add_argument("sbm", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    if args.output.exists():
        p.error("Choose a new output directory")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        bundle = Path(tmp) / "bundle"
        manifest = {}
        for root, path in inputs(args.dfb, args.sbm):
            if not path.resolve().is_relative_to(root.resolve()):
                raise ValueError(f"Input outside source tree: {path}")
            key = "dfb" if root == args.dfb else "sbm"
            dest = bundle / "sources" / key / path.relative_to(root)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
            manifest[dest.relative_to(bundle).as_posix()] = hashlib.sha256(dest.read_bytes()).hexdigest()
        (bundle / "inputs.json").write_bytes(json.dumps(manifest, indent=1, sort_keys=True).encode())
        for name, expected in PINS.items():
            if name != "inputs.json":
                shutil.copyfile(Path(__file__).with_name(name), bundle / name)
            if hashlib.sha256((bundle / name).read_bytes()).hexdigest() != expected:
                raise ValueError(f"{name} does not match taint_score. Check revisions and line endings.")
        bundle.rename(args.output)
    print(f"Verified {len(manifest)} inputs in {args.output}")


if __name__ == "__main__":
    main()
