"""Akto tests-library templates (services/akto/, unchanged, MIT) judged on what SADE observes.

A template is read with PyYAML safe_load and never run. Two kinds are kept (services/akto/NOTICE):
  passive     execute sends the original request unchanged: api_selection_filters and validate are judged on the
              observed request and response.
  path_probe  execute only changes the URL path (modify_url): judged as "an observed request to that path got the
              response code validate expects". Body and header conditions of validate are not checked while SADE
              does not store bodies and headers (the evidence says so); everything else in validate is.

What SADE observes per API (result.inventory): method, path template and response codes (usage.status_counts).
Request and response headers and bodies are not collected, so a template that needs them is `needs_data`; it
is judged by the same code once a record carries them. Operators or features this adapter does not implement
make a template `unsupported`, with the reason.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

AKTO_DIR = Path(__file__).with_name("akto")

# Data a template can test, by Akto key, and its name in data_needed.
DATA = {"method": "method", "url": "url", "response_code": "response code",
        "request_headers": "request headers", "response_headers": "response headers",
        "request_payload": "request body", "response_payload": "response body", "query_param": "query parameters"}
OBSERVED = {"method", "url", "response_code"}  # what SADE has today
COMPARE = {"eq", "neq", "gt", "gte", "lt", "lte"}
TEXT = {"contains_either", "contains_all", "not_contains", "regex"}
LOGIC = {"and", "or"}
EACH = {"for_one", "for_all"}
SUPPORTED = COMPARE | TEXT | LOGIC | EACH | {"key", "value", "length"}
# Akto category → SADE category
CATEGORY = {"MHH": "headers", "CORS": "headers", "SVD": "headers", "NO_AUTH": "headers", "SM": "exposure"}


class Unsupported(ValueError):
    pass


# ---- three-valued evaluation: True, False, or None (the data is not observed) ---------------------------------


def _num(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _compare(op: str, actual, expected) -> bool:
    if op in ("eq", "neq"):
        same = str(actual).lower() == str(expected).lower() if isinstance(actual, str) else actual == expected
        return same if op == "eq" else not same
    a, e = _num(actual), _num(expected)
    if a is None or e is None:
        return False
    return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[op]


def _text_op(op: str, actual: str, expected) -> bool:
    values = expected if isinstance(expected, list) else [expected]
    text = actual.lower()
    if op == "contains_either":
        return any(str(v).lower() in text for v in values)
    if op == "contains_all":
        return all(str(v).lower() in text for v in values)
    if op == "not_contains":
        return not any(str(v).lower() in text for v in values)
    return re.search(str(expected), actual) is not None  # regex


def _and(results):
    results = list(results)
    if any(r is False for r in results):
        return False
    return None if any(r is None for r in results) else True


def _or(results):
    results = list(results)
    if any(r is True for r in results):
        return True
    return None if any(r is None for r in results) else False


def _value(conditions: dict, actual) -> bool | None:
    """Every operator in `conditions` on one value (AND)."""
    out = []
    for op, arg in conditions.items():
        if op in COMPARE:
            out.append(_compare(op, actual, arg))
        elif op in TEXT:
            out.append(_text_op(op, actual if isinstance(actual, str) else json.dumps(actual), arg))
        elif op == "length":
            out.append(_value(arg, len(actual) if isinstance(actual, (str, list, dict)) else len(str(actual))))
        elif op in LOGIC:
            parts = [_value(c, actual) for c in arg]
            out.append(_and(parts) if op == "and" else _or(parts))
        else:
            raise Unsupported(f"operator {op}")
    return _and(out)


def _pairs(conditions: dict, pairs: list[tuple[str, Any]]) -> bool | None:
    """Conditions on a set of key/value pairs (headers, JSON body fields)."""
    out = []
    for op, arg in conditions.items():
        if op in EACH:
            hits = []
            for k, v in pairs:
                checks = []
                if "key" in arg:
                    checks.append(_value(arg["key"], k))
                if "value" in arg:
                    checks.append(_value(arg["value"], v))
                hits.append(_and(checks))
            out.append(_or(hits) if op == "for_one" else _and(hits))
        elif op in LOGIC:
            parts = [_pairs(c, pairs) for c in arg]
            out.append(_and(parts) if op == "and" else _or(parts))
        else:  # an operator on the pairs as one text
            out.append(_value({op: arg}, "\n".join(f"{k}: {v}" for k, v in pairs)))
    return _and(out)


def _payload_pairs(body: str) -> list[tuple[str, Any]]:
    try:
        doc = json.loads(body)
    except ValueError:
        return []
    pairs, stack = [], [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                pairs.append((str(k), v))
                stack.append(v)
        elif isinstance(node, list):
            stack.extend(node)
    return pairs


def evaluate(conditions: dict | None, record: dict[str, Any], *, skip: frozenset = frozenset()) -> bool | None:
    """api_selection_filters or validate on one observed request. Missing data → None. `skip`: data keys to
    leave out (path probes skip bodies and headers)."""
    out = []
    for key, cond in (conditions or {}).items():
        if key in LOGIC:
            parts = [evaluate(c, record, skip=skip) for c in cond]
            out.append(_and(parts) if key == "and" else _or(parts))
            continue
        if key not in DATA:
            raise Unsupported(f"data key {key}")
        if key in skip:
            continue
        actual = record.get(key)
        if actual is None:
            out.append(None)
        elif key in ("request_headers", "response_headers"):
            out.append(_pairs(cond, list(actual.items())))
        elif key in ("request_payload", "response_payload") and any(op in EACH for op in cond):
            out.append(_pairs(cond, _payload_pairs(actual)))
        else:
            out.append(_value(cond, actual))
    return _and(out)


# ---- template analysis ---------------------------------------------------------------------------------------


def _walk(node, keys: set, ops: set, strings: list):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in DATA:
                keys.add(k)
            else:
                ops.add(k)
            _walk(v, keys, ops, strings)
    elif isinstance(node, list):
        for v in node:
            _walk(v, keys, ops, strings)
    elif isinstance(node, str):
        strings.append(node)


@dataclass
class Template:
    file: str  # path under services/akto
    doc: dict
    text: str  # the original file, unchanged
    kind: str = "passive"  # passive | path_probe
    paths: list[str] = field(default_factory=list)  # path_probe: path suffixes the template requests
    absolute_paths: set[str] = field(default_factory=set)  # paths rooted at the QA origin, not the API path
    data_needed: list[str] = field(default_factory=list)
    unsupported: str | None = None

    @property
    def id(self) -> str:
        return self.doc["id"]

    @property
    def info(self) -> dict:
        return self.doc.get("info") or {}

    @property
    def availability(self) -> str:
        if self.unsupported:
            return "unsupported"
        return "needs_data" if self.data_needed else "ready"


def _probe_paths(doc: dict) -> tuple[list[str], set[str]]:
    """Path suffixes a modify_url template requests. ${urlVar} is the original URL; other ${name} come from
    wordLists (static lists only); regex_replace applies to the URL built so far."""
    words = doc.get("wordLists") or {}
    current = ["${urlVar}"]
    for request in (doc.get("execute") or {}).get("requests") or []:
        for step in request.get("req") or []:
            if not isinstance(step, dict) or "modify_url" not in step:
                continue
            target = step["modify_url"]
            if isinstance(target, dict) and "regex_replace" in target:
                rr = target["regex_replace"]
                current = [re.sub(rr["regex"], rr["replace_with"], c) for c in current]
                continue
            if not isinstance(target, str):
                raise Unsupported("modify_url form")
            expanded = [target]
            for name in re.findall(r"\$\{(\w+)\}", target):
                if name == "urlVar":
                    continue
                values = words.get(name)
                if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                    raise Unsupported(f"variable ${{{name}}} without a static word list")
                expanded = [e.replace(f"${{{name}}}", v) for e in expanded for v in values]
            current = expanded
    paths = []
    absolute_paths = set()
    for c in current:
        if c.startswith("${urlVar}"):
            suffix = c[len("${urlVar}"):]
            path = suffix if suffix.startswith("/") else "/" + suffix
        elif c.startswith("/"):
            path = c  # an absolute path on the same host
            absolute_paths.add(path)
        else:
            continue  # another host (http://${hostVal}...): not something SADE observes for this API
        if "${" in path:
            continue
        paths.append(path)
    paths = sorted(set(paths) - {"", "/"})  # the site root alone tells nothing without the body
    if not paths:
        raise Unsupported("no probed path SADE can observe (site root, another host, or a variable)")
    return paths, absolute_paths & set(paths)


def analyze(file: str, text: str) -> Template:
    doc = yaml.safe_load(text)
    t = Template(file=file, doc=doc, text=text)
    actions = {k for r in (doc.get("execute") or {}).get("requests") or [] for s in r.get("req") or []
               if isinstance(s, dict) for k in s}
    keys, ops, strings = set(), set(), []
    try:
        if actions - {"modify_url", "follow_redirect"}:
            raise Unsupported("execute changes the request: " + ", ".join(sorted(actions)))
        validate = doc.get("validate") or {}
        if "modify_url" in actions:
            t.kind = "path_probe"
            t.paths, t.absolute_paths = _probe_paths(doc)
            if "response_code" not in validate:
                raise Unsupported("the verdict depends only on the response body or headers")
            _walk(validate, keys, ops, strings)
            skip = {"request_headers", "response_headers", "request_payload", "response_payload"}
            if "response_headers" in validate and "response_payload" not in validate:
                skip -= {"response_headers"}  # the headers are the point of the check (e.g. a version in Server)
            keys -= skip
        else:
            _walk(doc.get("api_selection_filters"), keys, ops, strings)
            _walk(validate, keys, ops, strings)
        bad = sorted(ops - SUPPORTED)
        if bad:
            raise Unsupported("operator " + ", ".join(bad))
        if any("${" in s for s in strings):
            raise Unsupported("${variable} in a condition")
    except Unsupported as e:
        t.unsupported = str(e)
    t.data_needed = sorted(DATA[k] for k in keys - OBSERVED)
    return t


def load() -> list[Template]:
    return [analyze(p.relative_to(AKTO_DIR).as_posix(), p.read_text(encoding="utf-8"))
            for p in sorted(AKTO_DIR.rglob("*.y*ml"))]


def remediation(template: Template) -> str | None:
    """First paragraph of remediation/<subCategory>.md, when the file exists."""
    path = AKTO_DIR / "remediation" / f"{template.info.get('subCategory')}.md"
    if not path.is_file():
        return None
    paragraph: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines() + [""]:
        line = line.strip()
        if not line or line.startswith("#"):
            if paragraph:
                return " ".join(paragraph)
            continue
        if line.startswith(("```", "-", "*", "|", ">")):
            if paragraph:
                return " ".join(paragraph)
            continue
        paragraph.append(line)
    return None


def records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Observed requests of one API: one record per response code seen (no headers or bodies)."""
    counts = (payload.get("sade.usage") or {}).get("status_counts") or {}
    base = {"method": payload.get("http.request.method"), "url": payload.get("sade.path_template")}
    return [{**base, "response_code": int(code)} for code, n in counts.items() if str(code).isdigit() and n]


def probe_hits(template: Template, path: str | None) -> bool:
    text = (path or "").lower()
    return any(text == p.lower() or text.endswith(p.lower()) for p in template.paths)


def judge(template: Template, payload: dict[str, Any]) -> tuple[bool, bool, str]:
    """(applicable, violated, values) on one API. Callers judge only `ready` templates."""
    rows = records(payload)
    if template.kind == "path_probe":
        if not probe_hits(template, payload.get("sade.path_template")):
            return False, False, ""
        skip = frozenset({"request_headers", "response_headers", "request_payload", "response_payload"})
        hit = [r for r in rows if evaluate(template.doc.get("validate"), r, skip=skip) is True]
        codes = sorted({r["response_code"] for r in hit})
        values = f"path={payload.get('sade.path_template')}, response_code={codes or sorted(r['response_code'] for r in rows)}"
        return True, bool(hit), values
    selected = [r for r in rows if evaluate(template.doc.get("api_selection_filters"), r) is True]
    if not selected:
        return False, False, ""
    hit = [r for r in selected if evaluate(template.doc.get("validate"), r) is True]
    return True, bool(hit), f"response_code={sorted({r['response_code'] for r in (hit or selected)})}"
