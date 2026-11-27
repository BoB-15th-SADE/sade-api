"""Write the OpenAPI snapshot: the document the app serves at /api/v1/openapi.json (api.md v1.6.3).

    uv run python -m sade_backend.openapi_snapshot

Writes apps/backend/openapi.json. Keys are sorted and the file ends with a newline, so the same models always
give the same file.
"""

import json
from pathlib import Path
from typing import Any

SNAPSHOT = Path(__file__).resolve().parents[2] / "openapi.json"


def render(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def current() -> str:
    from sade_backend.main import app

    return render(app.openapi())


def main() -> None:
    SNAPSHOT.write_text(current(), encoding="utf-8", newline="\n")
    print(f"wrote {SNAPSHOT}")


if __name__ == "__main__":
    main()
