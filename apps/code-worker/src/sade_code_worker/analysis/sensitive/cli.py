"""File input entry point for a completed Code Scan bundle."""
import argparse
import json
import sys
from uuid import UUID

import psycopg

from .pipeline import after_code_scan
from .validation import read_json


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze staged Code Scan 1.0 artifacts and save judgments")
    parser.add_argument("--inventory-id", required=True, type=UUID, help="Existing staged Inventory row UUID")
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--flow", required=True)
    parser.add_argument("--openapi", action="append", default=[], help="Repeat for every generated service document")
    parser.add_argument("--rules", help="Rule snapshot JSON; omitted means the existing 19 default types")
    parser.add_argument("--analysis-at", required=True, help="Timezone-aware ISO timestamp")
    parser.add_argument("--job-id", type=UUID, help="Classification job UUID")
    args = parser.parse_args(argv)
    try:
        specs = {}
        for path in args.openapi:
            doc = read_json(path)
            service = doc["info"]["title"]
            if service in specs:
                raise ValueError("Duplicate service OpenAPI document")
            specs[service] = doc
        result = after_code_scan(read_json(args.inventory), read_json(args.flow), specs,
                                 rules=read_json(args.rules) if args.rules else {},
                                 inventory_id=args.inventory_id, analysis_at=args.analysis_at, job_id=args.job_id)
        print(json.dumps(result))
        return 1 if result["status"] == "failed" else 0
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, psycopg.Error) as error:
        # Do not expose source declaration values or database credentials in stderr.
        print("Sensitive analysis failed: " + type(error).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
