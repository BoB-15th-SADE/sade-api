"""Security verification table from results/*.json (+ stack_results/*.json when present). UTF-8 output."""
import json
import sys
from collections import Counter
from pathlib import Path

res, stack = Path(sys.argv[1]), Path(sys.argv[2])
out = []
head1 = ("| 저장소 | API | 쓰기 본문 | 응답 스키마 | 인증 req/opt/unk | 인가 | 소유자 확인 | IDOR 후보 | 인증 없는 쓰기 | "
         "민감 API | 인증 없는 민감 API | 민감 컬렉션 | 민감 컬렉션 접근(쓰기/읽기) | 응답 민감 필드 | 값 흐름 DB 쓰기/읽기 | 외부 HTTP | 로그 | 응답 | taint complete/partial/미분석 |")
out += [head1, "|" + "---|" * head1.count("|")[:-1] if False else "|" + "---|" * (head1.count("|") - 1)]
for p in sorted(res.glob("*.json")):
    if p.name.endswith(".apis.json"):
        continue
    d = json.loads(p.read_text("utf-8"))
    s = d["security"]
    a = d["auth"]
    sinks = s["flow_sinks"]
    t = s["taint"]
    ops = s["sensitive_collection_ops"]
    out.append(f"| {d['repo'].split('__')[-1]} | {d['apis_nextjs']} | {d['write_body_known']}/{d['writes']} | {d['resp_known']}/{d['apis_nextjs']} | "
               f"{a.get('required', 0)}/{a.get('optional', 0)}/{a.get('unknown', 0)} | {s['authz']} | {s['owner']} | {s['idor_candidates']} | "
               f"{s['unauth_write']} | {s['sensitive_apis']} | {s['unauth_sensitive']} | {len(s['sensitive_collections'])} | "
               f"{ops.get('write', 0)}/{ops.get('read', 0)} | {s['response_sensitive']} | "
               f"{sinks.get(str(('database', 'write')), 0)}/{sinks.get(str(('database', 'read')), 0)} | {sinks.get('http', 0)} | {sinks.get('log', 0)} | {sinks.get('response', 0)} | "
               f"{t.get('complete', 0)}/{t.get('partial', 0)}/{t.get('not_analyzed', 0)} |")
out.append("")
head2 = "| 저장소 | 스택 API | 우선순위 등급 | 주요 규칙 | anonymous_allowed | table-reach (컬렉션: 작업, API 수) | data-flows 행 |"
out += [head2, "|" + "---|" * (head2.count("|") - 1)]
for p in sorted(stack.glob("*.json")) if stack.exists() else []:
    d = json.loads(p.read_text("utf-8"))
    reach = "; ".join(f"{r['table']}: {'/'.join(r['operations'])} {r['apis']}" for r in d["table_reach"][:6])
    out.append(f"| {d['repo'].split('__')[-1]} | {d['apis']} | {d['grades']} | {dict(list(d['rules'].items())[:4])} | {d['anonymous_allowed']} | "
               f"{reach} | {d['data_flow_kinds']} |")
print("\n".join(out))
