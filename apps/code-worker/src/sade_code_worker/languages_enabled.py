"""Languages still behind a switch (decision G1): SADE_LANG_PYTHON=1 (FastAPI), SADE_LANG_RUST=1 (reqwest calls).

Any other value, or none, leaves the language off from the very first step: its files are not read
(github_source_reader, pyrs_sources), so the other languages' input, file limit and results stay as they were.
"""

import os


def python_enabled() -> bool:
    return os.environ.get("SADE_LANG_PYTHON", "").strip() == "1"


def rust_enabled() -> bool:
    return os.environ.get("SADE_LANG_RUST", "").strip() == "1"
