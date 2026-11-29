"""Full scan output of the Spring fixture folders, kept as readable golden files.

The language-adapter refactor must leave these byte for byte unchanged. To rewrite them on purpose:
SADE_GOLDEN=record PYTHONHASHSEED=0 pytest tests/code_worker/test_spring_golden_fixtures.py
"""

import json
import os
from pathlib import Path

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

HERE = Path(__file__).parent
FIXTURES = {
    "spring_shop": HERE / "fixtures" / "spring_shop",
    "spring_build_evidence": HERE / "fixtures" / "spring_build_evidence",
}


def _files(root: Path) -> dict[str, str]:
    return {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(root.rglob("*"))
            if path.is_file() and "/src/test/" not in path.as_posix() and path.suffix != ".py"}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_spring_fixture_output_is_unchanged(name):
    snapshot = SourceSnapshot(f"fixture/{name}", f"https://github.com/fixture/{name}", "f" * 40, None,
                              _files(FIXTURES[name]))
    text = json.dumps(scan_snapshot(snapshot, f"golden-{name}"), ensure_ascii=False, indent=1) + "\n"
    golden = HERE / "golden" / f"{name}.json"
    if os.environ.get("SADE_GOLDEN") == "record":
        golden.parent.mkdir(exist_ok=True)
        golden.write_text(text, encoding="utf-8", newline="\n")
    assert text == golden.read_text(encoding="utf-8"), f"{name} scan output changed"
