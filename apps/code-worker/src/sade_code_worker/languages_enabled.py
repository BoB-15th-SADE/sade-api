"""Language switches (decision G1): SADE_LANG_PYTHON (FastAPI), SADE_LANG_RUST (reqwest calls). On by default since
stage 7; "0" turns a language off.

A language that is off is off from the very first step: its files are not read (github_source_reader,
pyrs_sources), so the other languages' input, file limit and results stay as they were without it.
"""

import os


def python_enabled() -> bool:
    return os.environ.get("SADE_LANG_PYTHON", "1").strip() != "0"


def rust_enabled() -> bool:
    return os.environ.get("SADE_LANG_RUST", "1").strip() != "0"
