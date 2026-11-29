"""Rewrites expected/*.json from the current mapper. Run only after checking the diff by hand:

    uv run python apps/analysis-worker/tests/mapping/regenerate_expected.py
"""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("mapping_conftest", HERE / "conftest.py")
conftest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(conftest)

from sade_analysis_worker.mapping import build_results  # noqa: E402

inventory, flow = build_results(conftest.scenario_inputs(), conftest.FakeCounts())
for name, value in (("result_inventory.json", inventory), ("result_flow.json", flow)):
    (HERE / "expected" / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
