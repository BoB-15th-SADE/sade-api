import json
import sys
from pathlib import Path

rows = ["| 저장소 | route 메서드 | SADE API | 누락 | 쓰기 API 본문 필드 | 응답 스키마 | 민감정보(API/필드) | 인증 required/optional/unknown | DB 흐름 API | 컬렉션(상위) | 스캔 상태 |",
        "|---|---|---|---|---|---|---|---|---|---|---|"]
for path in sorted(Path(sys.argv[1]).glob("*.json")):
    if path.name.endswith(".apis.json"):
        continue
    d = json.loads(path.read_text("utf-8"))
    n = d["apis_nextjs"] or 1
    a = d["auth"]
    cols = ", ".join(f"{k}" for k in list(d["collections"])[:4] if k != "None")
    w = d["writes"] or 0
    rows.append(f"| {d['repo']} | {d['route_methods']}{' + pages ' + str(d['pages_api_files']) + '파일' if d['pages_api_files'] else ''} | {d['apis_nextjs']} | "
                f"{len(d['missing'])} | {d['write_body_known']}/{w} ({100 * d['write_body_known'] // max(w, 1)}%) | "
                f"{d['resp_known']}/{d['apis_nextjs']} ({100 * d['resp_known'] // n}%) | {d['sensitive']['apis']}/{d['sensitive'].get('fields', 0)} | "
                f"{a.get('required', 0)}/{a.get('optional', 0)}/{a.get('unknown', 0)} | {d['apis_with_db']} | {cols} | {d['scan_status']} |")
print("\n".join(rows))
