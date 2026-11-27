"""Sensitive data types in log bodies, sent to vector as `sade.detections`.

Two of the three sensitive data engines live here, both reading the one ruleset of sade_common.sensitive
(the 19 built-in types plus the rules saved in Data Types):
  - detect / detect_row: CSV uploads (backend reads the body columns before sending rows to vector)
  - vrl_lines: the same detection as VRL for syslog and Kafka (log_mapping.stream_vrl), whose rows never pass
    through backend
Shared cases (sade_common.sensitive) hold both to the same results.

Values are read in memory only. Nothing here logs, stores or returns a value. The result is a set of type ids
(`email`, `card_number`): the same labels the code and spec findings use, so one API never gets both.
"""

import json
import re
import urllib.parse

import psycopg
from sade_common import sensitive

BUILTIN = sensitive.effective(None)

# Read-only views of sade_common.sensitive for older callers (policy_engine, tests). Not copies: change builtin.json.
# (id, label, category, sensitivity, field names)
TYPE_DEFS = [(t["id"], t["label"], t["category"], t["sensitivity"], " ".join(t["fields"])) for t in BUILTIN.types]
LABELS = [type_id for type_id, *_ in TYPE_DEFS]  # labels are type ids, as in code and spec findings
name_key = sensitive.name_key
NAME_LABELS: dict[str, str] = {key: next(iter(ids)) for key, ids in BUILTIN.names.items()}

UserRules = sensitive.Ruleset  # saved Data Types rules joined with the built-in types


def value_labels(text: str) -> set[str]:
    """Built-in types found in one value (email, phone, rrn, foreign_id, card_number, access_token)."""
    return BUILTIN.value_types(text)


def user_rules(payload: dict | None) -> sensitive.Ruleset | None:
    """The ruleset for a saved Data Types payload (ops.sensitive_rules), or None for a payload that is not one."""
    if not isinstance(payload, dict):
        return None
    return sensitive.effective(payload)


def _saved_payload() -> dict | None:
    from sade_common import db as common_db
    try:
        with common_db.connect() as conn:
            row = conn.execute("SELECT payload FROM ops.sensitive_rules ORDER BY version DESC LIMIT 1").fetchone()
    except (psycopg.Error, RuntimeError, OSError, ValueError):
        return None
    return row[0] if row else None


def saved_rules() -> sensitive.Ruleset | None:
    """The current saved rules, or None (built-in detection only) when they cannot be read."""
    return user_rules(_saved_payload())


def detect(body: str | None, rules: sensitive.Ruleset | None = None) -> set[str]:
    """Type ids found in one body. JSON: field names and leaf values; anything else: the whole text as one value.

    rules None: the built-in types. A string or integer leaf meets every value rule; a float leaf only the saved
    whole-value rules (as before: the built-in checks never read floats).
    """
    rules = rules or BUILTIN
    if not body or not body.strip():
        return set()
    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError):
        parsed = None
    if not isinstance(parsed, (dict, list)):
        return rules.value_types(body)
    found: set[str] = set()
    stack = [parsed]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                found |= rules.field_types(key)
                stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            found |= rules.value_types(node)
        elif isinstance(node, bool) or node is None:
            continue
        elif isinstance(node, int):
            found |= rules.value_types(str(node))
        elif isinstance(node, float):
            found |= rules.value_types(str(node), search=False)
    return found


BODY_FIELDS = ("http.request.body.content", "http.response.body.content")


class BodyColumns(list):
    """body_columns() result: the column names, carrying the Data Types rules to detect_row. vector_client passes
    this list through to detect_row unchanged, so the rules need no other path."""

    rules: sensitive.Ruleset | None = None


def body_columns(mapping: dict, rules: sensitive.Ruleset | None = None) -> list[str]:
    """CSV columns read into the two body fields. Only `column` rules read a column for them."""
    columns = BodyColumns()
    columns.rules = rules
    columns.mapping = mapping
    for field in BODY_FIELDS:
        rule = mapping.get(field) or {}
        if rule.get("kind") == "column" and rule.get("column") not in columns:
            columns.append(rule["column"])
    return columns


def detect_row(row: dict, columns: list[str]) -> list[str]:
    """Sorted type ids for one CSV row, from its body columns. [] when nothing is found."""
    found: set[str] = set()
    rules = getattr(columns, "rules", None)
    for column in columns:
        value = row.get(column)
        if isinstance(value, str):
            found |= detect(value, rules)
    return sorted(found)


def priority_evidence(event: dict, rules: sensitive.Ruleset | None = None) -> dict:
    """Value-free evidence for one mapped event, before URL removal/masking. No inferred external leg or context."""
    rules = rules or BUILTIN
    categories = {t["id"]: t["category"] for t in rules.types}
    coverage = dict.fromkeys(("request_body", "response_body", "path", "query"), "not_available")
    marks = {"request": {}, "response": {}}

    def mark(direction, type_id, location, detection, present):
        credential = "password" if type_id == "password" else (
            "unknown" if categories.get(type_id) == "credential" else "not_credential")
        key = (type_id, location, detection, str(present))
        marks[direction][key] = {"type_id": type_id, "location": location, "detection": detection,
                                 "value_present": present, "credential_kind": credential, "context_confirmed": None}

    def values(text, direction, location, search=True):
        for rule in rules.value_rules:
            if (search or rule.match == "full") and rule.hit(text):
                mark(direction, rule.type_id, location, "format" if rule.match == "full" else "value", bool(text))

    for direction in ("request", "response"):
        body = event.get(f"http.{direction}.body.content")
        if body is None:
            continue
        text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        structured = isinstance(parsed, (dict, list))
        coverage[f"{direction}_body"] = "complete" if structured and not rules.skipped else "partial"
        stack = [parsed] if structured else [text]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, value in node.items():
                    for type_id in rules.field_types(key):
                        mark(direction, type_id, "body", "name", None)
                    stack.append(value)
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str):
                values(node, direction, "body")
            elif isinstance(node, (int, float)) and not isinstance(node, bool):
                values(str(node), direction, "body", search=isinstance(node, int))
    path = event.get("url.path")
    scheme = "unknown"
    if isinstance(path, str) and path:
        try:
            url = urllib.parse.urlsplit(path)
        except ValueError:
            coverage["path"] = coverage["query"] = "unsupported"
        else:
            if url.scheme.lower() in ("http", "https"):
                scheme = url.scheme.lower()
            coverage["path"] = coverage["query"] = "partial" if rules.skipped else "complete"
            values(urllib.parse.unquote(url.path), "request", "path")
            for key, value in urllib.parse.parse_qsl(url.query, keep_blank_values=True):
                for type_id in rules.field_types(key):
                    mark("request", type_id, "query", "name", bool(value))
                values(value, "request", "query")
    explicit = event.get("url.scheme")
    if explicit in ("http", "https"):
        scheme = explicit if scheme in ("unknown", explicit) else "unknown"
    observations = []
    for direction in ("request", "response"):
        observations.append({"point_id": None, "point_kind": "unknown", "direction": direction,
                             "scheme": scheme, "scheme_basis": "observed" if scheme != "unknown" else "unknown",
                             "external": None, "sensitive": sorted(marks[direction].values(), key=lambda m: json.dumps(m, sort_keys=True))})
    return {"schema_version": "priority-evidence-v1", "coverage": coverage, "observations": observations}


def priority_row(row: dict, columns: list[str]) -> dict:
    """Read only explicitly mapped raw columns; the same saved rules as the legacy CSV labels."""
    event = {"url.scheme": row.get("url.scheme")}
    for field in (*BODY_FIELDS, "url.path"):
        rule = getattr(columns, "mapping", {}).get(field) or {}
        kind = rule.get("kind")
        if kind in ("column", "url_path"):
            event[field] = row.get(rule["column"])
        elif kind == "request_line":
            parts = str(row.get(rule["column"]) or "").strip().split(" ")
            if len(parts) >= 2:
                event[field] = parts[1]
    return priority_evidence(event, getattr(columns, "rules", None))


def priority_vrl_lines(rules: sensitive.Ruleset | None = None) -> list[str]:
    """Same supported metadata as priority_evidence, on mapped `out`; never trusts forwarding headers."""
    rules = rules or BUILTIN
    names = json.dumps({k: sorted(v) for k, v in rules.names.items()}, sort_keys=True, ensure_ascii=False).replace("$", "$$")
    credentials = json.dumps(sorted(t["id"] for t in rules.types if t["category"] == "credential"))
    lines = [
        'pcov = {"request_body": "not_available", "response_body": "not_available", "path": "not_available", "query": "not_available"}',
        'pmarks = {"request": [], "response": []}', f"pnames = {names}", f"pcredentials = {credentials}",
        'pscheme = "unknown"', 'purl = to_string(out."url.path") ?? ""',
        'pbase = to_string(split(purl, "?")[0])', 'ppath = to_string(split(pbase, "#")[0])', 'pquery = ""',
        'if contains(purl, "?") { pq = to_string(split(purl, "?")[1]); pquery = to_string(split(pq, "#")[0]) }',
        'purl_ok = true',
        'if match(purl, r\'^[A-Za-z][A-Za-z0-9+.-]*://\') {',
        '  pu, pe = parse_url(purl)', '  if pe == null {', '    ppath = pu.path',
        '    if includes(["http", "https"], pu.scheme) { pscheme = pu.scheme }',
        '  } else { purl_ok = false }', '}',
        'pexplicit = string(get(out, ["url.scheme"]) ?? null) ?? ""',
        'if includes(["http", "https"], pexplicit) {',
        '  pscheme = if pscheme == "unknown" || pscheme == pexplicit { pexplicit } else { "unknown" }', '}',
        'punits = []',
        'for_each(["request", "response"]) -> |_i, pd| {',
        '  pb = get(out, ["http." + pd + ".body.content"]) ?? null',
        '  if pb != null {', '    pt = if is_string(pb) { string!(pb) } else { encode_json(pb) }',
        '    pj, perr = parse_json(pt)',
        '    structured = perr == null && (is_object(pj) || is_array(pj))',
        f'    pstate = if structured {{ "{"partial" if rules.skipped else "complete"}" }} else {{ "partial" }}',
        '    pcov = set!(pcov, [pd + "_body"], pstate)',
        '    if structured {',
        f'      for_each(parse_regex_all!(encode_json(pj), {vrl_regex(_TOKENS)})) -> |_j, tok| {{',
        '        if tok.s != null {',
        r'''          pv = string(parse_json("\"" + string!(tok.s) + "\"") ?? "") ?? string!(tok.s)''',
        '          punits = push(punits, {"v": pv, "direction": pd, "location": "body", "name": tok.k != null && tok.k != "", "present": null, "all": true})',
        '        } else if tok.n != null {',
        '          punits = push(punits, {"v": string!(tok.n), "direction": pd, "location": "body", "name": false, "present": null, "all": match(string!(tok.n), r\'^-?[0-9]+$$\')})',
        '        }', '      }', '    } else {',
        '      punits = push(punits, {"v": pt, "direction": pd, "location": "body", "name": false, "present": null, "all": true})',
        '    }', '  }', '}',
        'if purl != "" {',
        f'  pcov.path = if purl_ok {{ "{"partial" if rules.skipped else "complete"}" }} else {{ "unsupported" }}',
        '  pcov.query = pcov.path', '  if purl_ok {',
        '    punits = push(punits, {"v": decode_percent(to_string(ppath)), "direction": "request", "location": "path", "name": false, "present": null, "all": true})',
        '    for_each(split(pquery, "&")) -> |_i, pair| {',
        '      if pair != "" {',
        '        parts = split(pair, "=", limit: 2)',
        '        pk = decode_percent(replace(to_string(parts[0]), "+", " "))',
        '        pv = decode_percent(replace(to_string(parts[1]), "+", " "))',
        '        punits = push(punits, {"v": pk, "direction": "request", "location": "query", "name": true, "present": pv != "", "all": true})',
        '        punits = push(punits, {"v": pv, "direction": "request", "location": "query", "name": false, "present": null, "all": true})',
        '      }', '    }', '  }', '}',
        'for_each(punits) -> |_i, unit| {', '  v = string(get(unit, ["v"]) ?? null) ?? ""',
        '  for_each(["name", "value", "format"]) -> |_j, mode| {', '    found = {}',
        '    if mode == "name" && unit.name == true {',
        '      for_each(array(get(pnames, [replace(downcase(v), r\'[\\W_]+\', "")]) ?? []) ?? []) -> |_k, id| { found = set!(found, [string!(id)], true) }',
        '    }',
    ]
    for mode, match in (("value", "search"), ("format", "full")):
        body = [line for rule in rules.value_rules if rule.match == match for line in _vrl_rule(rule)]
        if body:
            lines += [f'    if mode == "{mode}" && unit.name == false' + (' && unit.all == true' if mode == "value" else '') + ' {',
                      *["      " + line for line in body], '    }']
    lines += [
        '    for_each(found) -> |id, _yes| {',
        '      kind = if id == "password" { "password" } else if includes(pcredentials, id) { "unknown" } else { "not_credential" }',
        '      present = if mode == "name" { unit.present } else { v != "" }',
        '      pm = {"type_id": id, "location": unit.location, "detection": mode, "value_present": present, "credential_kind": kind, "context_confirmed": null}',
        '      pd = string!(unit.direction)', '      old = array!(get!(pmarks, [pd]))',
        '      if !includes(old, pm) { pmarks = set!(pmarks, [pd], push(old, pm)) }',
        '    }', '  }', '}', 'pobs = []',
        'pbasis = if pscheme != "unknown" { "observed" } else { "unknown" }',
        'for_each(["request", "response"]) -> |_i, pd| {',
        '  pobs = push(pobs, {"point_id": null, "point_kind": "unknown", "direction": pd, "scheme": pscheme, "scheme_basis": pbasis, "external": null, "sensitive": get!(pmarks, [pd])})',
        '}',
        'out."sade.priority_evidence" = {"schema_version": "priority-evidence-v1", "coverage": pcov, "observations": pobs}',
    ]
    return lines


# ── The same detection for syslog and Kafka, in VRL (log_mapping.stream_vrl) ──
# Each body is read like detect(): JSON is split into tokens (strings, numbers; a string followed by `:` is a key), a
# key is compared by name_key and every leaf value meets the value rules; anything else is one text value. Two
# differences remain: the boundary character after a validated hit (resident or card
# number) is consumed, since Rust regex has no look-around, and integers beyond 64 bits are read as floats.

_TOKENS = r'"(?P<s>(?:[^"\\]|\\.)*)"(?P<k>\s*:)?|(?P<n>-?[0-9][0-9.eE+-]*)'


def vrl_regex(regex: str) -> str:
    """A VRL raw regex literal. ' is written \\x27 (it would end the literal) and $ as $$ (vector reads $NAME in a
    config file as an environment variable; $$ is a literal $)."""
    out, i = [], 0
    while i < len(regex):
        ch = regex[i]
        if ch == "\\" and i + 1 < len(regex):
            pair = regex[i:i + 2]
            out.append("\\x27" if pair == "\\'" else pair)
            i += 2
            continue
        out.append("\\x27" if ch == "'" else ch)
        i += 1
    return "r'" + "".join(out).replace("$", "$$") + "'"


def _vrl_found(type_id: str) -> str:
    return f"found = set!(found, [{json.dumps(type_id)}], true)"


def _vrl_rule(rule: sensitive.ValueRule) -> list[str]:
    regex = vrl_regex(rule.vrl_regex)
    guard = f"contains(v, {json.dumps(rule.contains)}) && " if rule.contains else ""
    if rule.validator is None:
        return [f"if {guard}match(v, {regex}) {{ {_vrl_found(rule.type_id)} }}"]
    loop = f"for_each(parse_regex_all!(v, {regex})) -> |_i, m| {{"
    if rule.validator == "kr_birth_date":
        body = [
            '  century = if includes(["1", "2", "5", "6"], m.g) { "19" } else { "20" }',
            '  born = parse_timestamp(century + string!(m.y) + string!(m.m) + string!(m.d) + "000000", "%Y%m%d%H%M%S") ?? null',
            f"  if born != null {{ {_vrl_found(rule.type_id)} }}",
        ]
    elif rule.validator == "card_luhn":
        body = [
            "  c = string!(m.c)",
            r"""  digits = replace(c, r'\D', "")""",
            r"  if !match(c, r'^\d{6}-?[1-8]\d{6}$$') && length(digits) >= 13 && length(digits) <= 19 {",
            "    total = 0",
            "    n = length(digits)",
            "    for_each(chunks(digits, 1)) -> |i, ch| {",
            "      d = to_int(ch) ?? 0",
            "      if mod(n - 1 - i, 2) == 1 {",
            "        d = d * 2",
            "        if d > 9 { d = d - 9 }",
            "      }",
            "      total = total + d",
            "    }",
            f"    if mod(total, 10) == 0 {{ {_vrl_found(rule.type_id)} }}",
            "  }",
        ]
    else:
        raise ValueError("no VRL for validator " + str(rule.validator))
    lines = [loop, *body, "}"]
    if rule.contains:
        return [f"if contains(v, {json.dumps(rule.contains)}) {{", *["  " + x for x in lines], "}"]
    return lines


def vrl_lines(rules: sensitive.Ruleset | None = None) -> list[str]:
    """VRL that sets out."sade.detections" (sorted type ids, as detect_row) from the two body fields of `out`."""
    rules = rules or BUILTIN
    names = json.dumps({k: sorted(v) for k, v in rules.names.items()}, sort_keys=True, ensure_ascii=False)
    search = [r for r in rules.value_rules if r.match == "search"]
    full = [r for r in rules.value_rules if r.match == "full"]
    leaf = [x for r in search for x in _vrl_rule(r)]
    whole = [x for r in full for x in _vrl_rule(r)]
    lines = [
        f"# sade.detections: sensitive rules {rules.version} (sade_common.sensitive; log_detection.vrl_lines, as CSV uploads)",
        "found = {}",
        f"dnames = {names}".replace("$", "$$"),
        'for_each([out."http.request.body.content", out."http.response.body.content"]) -> |_b, dbody| {',
        '  dtext = if is_string(dbody) { string!(dbody) } else { "" }',
        '  if strip_whitespace(dtext) != "" {',
        "    leaves = []",
        "    djson, derr = parse_json(dtext)",
        "    if derr == null && (is_object(djson) || is_array(djson)) {",
        f"      for_each(parse_regex_all!(encode_json(djson), {vrl_regex(_TOKENS)})) -> |_i, t| {{",
        "        if t.s != null {",
        r'''          dv = string(parse_json("\"" + string!(t.s) + "\"") ?? "") ?? string!(t.s)''',
        '          if t.k != null && t.k != "" {',
        r"""            for_each(array(get(dnames, [replace(downcase(dv), r'[\W_]+', "")]) ?? []) ?? []) -> |_j, dl| {""",
        "              found = set!(found, [string!(dl)], true)",
        "            }",
        "          } else {",
        '            leaves = push(leaves, {"v": dv, "all": true})',
        "          }",
        "        } else if t.n != null {",
        "          leaves = push(leaves, {\"v\": string!(t.n), \"all\": match(string!(t.n), r'^-?[0-9]+$$')})",
        "        }",
        "      }",
        "    } else {",
        '      leaves = [{"v": dtext, "all": true}]',
        "    }",
        "    for_each(leaves) -> |_l, leaf| {",
        "      v = string!(leaf.v)",
        *(["      if leaf.all == true {", *["        " + x for x in leaf], "      }"] if leaf else []),
        *["      " + x for x in whole],
        "    }",
        "  }",
        "}",
        "det = []",
        *[f'if (get(found, [{json.dumps(t)}]) ?? null) == true {{ det = push(det, {json.dumps(t)}) }}'
          for t in sorted(rules.enabled)],
        'if length(det) > 0 { out."sade.detections" = det }',
    ]
    return lines


_VERSION = re.compile(r"sensitive rules (sha256:[0-9a-f]+)")


def applied_version(transform_text: str) -> str | None:
    """The ruleset version a written stream transform applies (its sade.detections comment), or None."""
    m = _VERSION.search(transform_text)
    return m.group(1) if m else None
