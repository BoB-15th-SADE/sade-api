"""Totals of accuracy.py per group: Next.js samples vs Express / Nest samples. UTF-8 markdown."""
import io
import sys
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

sys.argv = ["accuracy.py", sys.argv[1]]
with redirect_stdout(io.StringIO()):
    import accuracy  # noqa: E402  (runs once, quietly; its functions are reused)

groups = {"Next.js (9)": [], "Express, Nest (2)": []}
for p in sorted((Path(sys.argv[1]) / "sade_facts").glob("*.json")):
    key = "Express, Nest (2)" if p.stem in ("hagopj13__node-express-boilerplate", "lujakob__nestjs-realworld") else "Next.js (9)"
    groups[key].append(p.stem)


def pct(a, b):
    return "-" if not b else f"{100 * a / b:.0f}% ({a}/{b})"


print("| 묶음 | API | 요청 필드 precision | 요청 필드 recall | 타입 일치 | 필수 일치 | 응답 필드 precision | 응답 필드 recall | 인증 판정률 | 판정한 것 중 일치 | 역할 검사 발견 | 소유자 확인 일치 | 민감 필드 precision | 민감 필드 recall | DB precision | DB recall |")
print("|" + "---|" * 16)
for name, repos in groups.items():
    c = Counter()
    for repo in repos:
        r = accuracy.sample_scores(repo)
        if r:
            c.update(r[0])
    print(f"| {name} | {c['apis']} | {pct(c['field_tp'], c['field_tp'] + c['field_fp'])} | {pct(c['field_tp'], c['field_tp'] + c['field_fn'])} | "
          f"{pct(c['type_ok'], c['type_checked'])} | {pct(c['req_ok'], c['req_checked'])} | {pct(c['resp_tp'], c['resp_tp'] + c['resp_fp'])} | "
          f"{pct(c['resp_tp'], c['resp_tp'] + c['resp_fn'])} | {pct(c['auth_decided'], c['auth_total'])} | {pct(c['auth_ok'], c['auth_decided'])} | "
          f"{pct(c['role_found'], c['role_cases'])} | {pct(c['owner_ok'], c['owner_total'])} | {pct(c['sens_tp'], c['sens_tp'] + c['sens_fp'])} | "
          f"{pct(c['sens_tp'], c['sens_tp'] + c['sens_fn'])} | {pct(c['db_tp'], c['db_tp'] + c['db_fp'])} | {pct(c['db_tp'], c['db_tp'] + c['db_fn'])} |")
