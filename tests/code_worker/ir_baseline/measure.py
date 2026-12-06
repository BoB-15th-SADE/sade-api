"""Scan time and peak memory of every IR fixture (kept apart from the tests: both vary between machines and runs).

Run from the repository root with the code-worker on PYTHONPATH:
    PYTHONHASHSEED=0 python tests/code_worker/ir_baseline/measure.py [--write --basis "<commit>: <reason>"]
Each scan runs in a fresh process (the analyzers cache parses, so a second scan in one process is not a real scan).
Time: median of 3 cold scans after one discarded warm-up scan, with bytecode caching on, so module compilation is not
counted (imports are not counted either). Memory: the process's peak working set after the scan
(Windows; includes the interpreter and the imports, so compare it only between runs on the same machine).
--write stores the result in ir_baseline/perf.json for the before/after comparison of a later stage.
"""

import json
import os
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
CHILD = """
import ctypes, ctypes.wintypes, json, sys, time
sys.path.insert(0, sys.argv[2])
from ir_baseline_harness import scan
started = time.perf_counter()
scan(sys.argv[1])
seconds = time.perf_counter() - started
class Counters(ctypes.Structure):
    _fields_ = [("cb", ctypes.wintypes.DWORD), ("PageFaultCount", ctypes.wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage",
        "PeakPagefileUsage")]
counters = Counters(cb=ctypes.sizeof(Counters))
ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
info = ctypes.windll.psapi.GetProcessMemoryInfo
info.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.wintypes.DWORD]
assert info(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
print(json.dumps({"seconds": seconds, "peak": counters.PeakWorkingSetSize}))
"""


def measure(name: str) -> dict:
    env = {key: value for key, value in os.environ.items() if key != "PYTHONDONTWRITEBYTECODE"}
    runs = [json.loads(subprocess.run([sys.executable, "-c", CHILD, name, str(HERE)], check=True, text=True,
                                      capture_output=True, env=env).stdout) for _ in range(4)][1:]
    return {"scan_seconds_median": round(statistics.median(run["seconds"] for run in runs), 3),
            "peak_working_set_mib": round(max(run["peak"] for run in runs) / 2 ** 20, 1)}


def main() -> None:
    sys.path.insert(0, str(HERE))
    from ir_baseline_harness import BASELINE, NAMES
    result = {name: measure(name) for name in NAMES}
    if "--basis" in sys.argv:
        result = {"_basis": sys.argv[sys.argv.index("--basis") + 1], **result}
    print(json.dumps(result, indent=1))
    if "--write" in sys.argv:
        (BASELINE / "perf.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
