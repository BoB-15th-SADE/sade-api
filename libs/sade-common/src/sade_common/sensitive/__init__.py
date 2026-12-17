"""One set of sensitive data rules for the three places that apply them:

  A. code-worker analysis/sensitive (code and spec field declarations: field names, no values)
  B. backend services/log_detection.py (CSV log bodies: field names and values)
  C. the syslog/Kafka mapping transform, VRL that backend writes from these rules (field names and values)

builtin.json holds the 19 built-in types. effective() joins them with the rules people saved in Data Types
(ops.sensitive_rules payload) and gives the ruleset every engine applies, with one version hash for all three.

Patterns are written so Python `re` and VRL (Rust regex) read them the same way: no look-around and no back
references (Rust has neither). The boundary around a built-in value pattern is kept apart (not_before, not_after)
and each engine writes it its own way: Python as look-around, VRL as a consumed character or the text edge.
Checks a regex cannot make (Luhn, a real birth date) are named validators; Python implements them here, the VRL
generator in backend, and the shared cases below hold both to the same results.

Nothing here reads, logs or keeps a value.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from importlib import resources
from re import _constants, _parser  # type: ignore[attr-defined]
from typing import Any

SCHEMA = 1
NORMALIZE = "camel-split+lower+strip-nonalnum"
VALIDATORS = ("card_luhn", "kr_birth_date")
CATEGORIES = ("personal", "financial", "credential")
SENSITIVITIES = ("high", "critical")


# ---- field names ------------------------------------------------------------------------------------------------


def name_key(name: Any) -> str:
    """The one field-name comparison: camelCase split, lower case, every non letter/digit removed.

    phoneNumber, phone_number, phone-number, PHONE NUMBER and phonenumber are all `phonenumber`. Once separators
    are removed the camelCase split changes nothing; it is named because code-worker's context rules still split
    words with it (rules.normalize) before they compare word lists.
    """
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return re.sub(r"[\W_]+", "", text.lower())


def name_words(name: Any) -> tuple[str, ...]:
    """A field name as lower-case words: camelCase, PascalCase (HTTPServer: http, server), snake_case, kebab-case and
    digits (address2: address, 2) split. Used only for compound taint-source names (Ruleset.source_types)."""
    text = re.sub(r"([a-z])([A-Z])|([A-Z])([A-Z][a-z])|([A-Za-z])([0-9])|([0-9])([A-Za-z])",
                  lambda m: "_".join(g for g in m.groups() if g), str(name))
    return tuple(w for w in re.split(r"[\W_]+", text.lower()) if w)


# Declared types that hold no text: a compound name with one of them is a flag, a count or a numeric id.
NON_TEXT_TYPES = frozenset({"boolean", "bool", "int", "integer", "long", "short", "byte", "float", "double", "number",
                            "bigint", "bigdecimal", "biginteger", "atomicinteger", "atomiclong"})


# ---- patterns ---------------------------------------------------------------------------------------------------

# Escapes Python and Rust read the same way. Letters: classes, anchors, control characters and code points.
# Not allowed: \Z (Rust has none), \< \> (Rust word boundaries, Python literals), \N, \0 (Python: NUL).
# \1-\9 are back references, which compile_pattern's grammar already refuses.
_LETTER_ESCAPES = set("dDsSwWbBAnrtfvxuU")
# Inline flags both engines read the same way. x is not: Rust also ignores spaces inside [...].
_FLAGS = set("ims")


def portable(pattern: str) -> None:
    """Raise ValueError unless Python `re` and VRL (Rust regex) read `pattern` the same way.

    Checked on the text, because the parsed form no longer shows escapes: a `[` or `&&`, `--`, `~~` inside a class
    (nested classes and set operations in Rust, literals in Python), `{` that is not a repetition (`a{,3}`, `a{x}`
    fail to compile in Rust, which would stop the whole stream transform), and the escapes and flags above.
    """
    i, n, in_class = 0, len(pattern), False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("A pattern cannot end with a backslash.")
            nxt = pattern[i + 1]
            if nxt in "123456789":  # a back reference: compile_pattern's grammar refuses it with its own message
                i += 2
                continue
            if nxt.isalnum() and nxt not in _LETTER_ESCAPES or nxt in "<>":
                raise ValueError(f"\\{nxt} is not supported: it differs between log upload and stream detection.")
            if in_class and nxt in "bAB":
                raise ValueError(f"\\{nxt} is not supported inside [...].")
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            elif ch == "[":
                raise ValueError("Escape [ inside [...] as \\[.")
            elif pattern.startswith(("&&", "--", "~~"), i):
                raise ValueError(f"{pattern[i:i + 2]} inside [...] is not supported: escape one of the two characters.")
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":  # a leading ] is a literal in Python, an empty class in Rust
                raise ValueError("Escape ] at the start of [...] as \\].")
            continue
        if ch == "{":
            m = re.match(r"\{\d+(?:,\d*)?\}", pattern[i:])
            if not m:
                raise ValueError("Use { only in a repetition such as {3} or {2,5}, or escape it as \\{.")
            i += len(m.group())
            continue
        if ch == "(" and pattern.startswith("(?", i):
            m = re.match(r"\(\?([a-zA-Z-]*)(?=[:)])", pattern[i:])
            if m and m.group(1) and set(m.group(1)) - _FLAGS - {"-"}:
                raise ValueError("Only the i, m and s flags are supported.")
        i += 1


@lru_cache(maxsize=256)
def compile_pattern(pattern):
    """Bound the supported regex grammar so user patterns cannot backtrack exponentially.

    Full-value identifier patterns support literals, classes, alternatives, anchors,
    fixed repetitions and one variable-length atom. Repeated groups, lookarounds
    and backreferences are intentionally unsupported. Built-in validators are separate.

    The original of code-worker rulebook.compile_pattern and backend policy_engine.compile_pattern (both import it
    now). It also refuses what Python and VRL read differently (portable), since the stream VRL applies the same
    patterns.
    """
    if not isinstance(pattern, str) or not pattern or len(pattern) > 300:
        raise ValueError('Use a regular expression of 1–300 characters.')
    portable(pattern)
    try:
        parsed = _parser.parse(pattern, 0)
        variable = 0

        def visit(nodes):
            nonlocal variable
            for op, arg in nodes:
                if op in (_constants.MAX_REPEAT, _constants.MIN_REPEAT):
                    low, high, child = arg
                    if len(child) != 1 or child[0][0] not in (_constants.LITERAL, _constants.NOT_LITERAL, _constants.IN, _constants.ANY):
                        raise ValueError('Repeated groups are not supported. Repeat a character or character class instead.')
                    if low != high:
                        variable += 1
                    if low > 1024 or high != _constants.MAXREPEAT and high > 1024:
                        raise ValueError('A repetition may contain at most 1,024 characters.')
                    visit(child)
                elif op == _constants.SUBPATTERN:
                    visit(arg[-1])
                elif op == _constants.BRANCH:
                    for branch in arg[1]:
                        visit(branch)
                elif op == _constants.IN:
                    if any(item[0] not in (_constants.LITERAL, _constants.RANGE, _constants.CATEGORY, _constants.NEGATE) for item in arg):
                        raise ValueError('Unsupported character class.')
                elif op not in (_constants.LITERAL, _constants.NOT_LITERAL, _constants.ANY, _constants.AT, _constants.CATEGORY):
                    raise ValueError('Lookarounds and backreferences are not supported.')

        visit(parsed)
        if variable > 1:
            raise ValueError('Use at most one variable-length repetition. Fixed repetitions such as {6} can be combined.')
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError('Invalid regular expression: ' + str(exc)) from None
    return compiled


def _builtin_pattern(pattern: str) -> re.Pattern:
    """Built-in patterns are reviewed, so they may repeat groups; they still must read the same in both engines."""
    compiled = re.compile(pattern)

    def visit(nodes):
        for op, arg in nodes:
            if op in (_constants.ASSERT, _constants.ASSERT_NOT, _constants.GROUPREF, _constants.GROUPREF_EXISTS):
                raise ValueError("built-in pattern uses look-around or a back reference: " + pattern)
            if op in (_constants.MAX_REPEAT, _constants.MIN_REPEAT):
                visit(arg[2])
            elif op == _constants.SUBPATTERN:
                visit(arg[-1])
            elif op == _constants.BRANCH:
                for branch in arg[1]:
                    visit(branch)

    visit(_parser.parse(pattern, 0))
    portable(pattern)
    return compiled


def _negate(char_class: str) -> str:
    """[\\d+] → [^\\d+]: the characters allowed next to a match, for engines without look-around."""
    if not (char_class.startswith("[") and char_class.endswith("]")) or char_class.startswith("[^"):
        raise ValueError("a boundary is a positive character class such as [\\d+]: " + char_class)
    return "[^" + char_class[1:]


# ---- validators (Python side; backend log_detection.vrl_lines is the VRL side) ------------------------------------


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


_RRN_SHAPE = re.compile(r"\d{6}-?[1-8]\d{6}")


def card_luhn(match: re.Match) -> bool:
    """13–19 digits that pass the Luhn check and are not shaped like a resident number (6 digits, -, 7 digits)."""
    text = match.group("c")
    if _RRN_SHAPE.fullmatch(text):
        return False
    digits = re.sub(r"\D", "", text)
    return 13 <= len(digits) <= 19 and _luhn(digits)


def kr_birth_date(match: re.Match) -> bool:
    """YYMMDD is a real date in the century the gender digit gives (1, 2, 5, 6: 1900s; others: 2000s)."""
    century = 1900 if match.group("g") in "1256" else 2000
    try:
        date(century + int(match.group("y")), int(match.group("m")), int(match.group("d")))
    except ValueError:
        return False
    return True


_VALIDATE = {"card_luhn": card_luhn, "kr_birth_date": kr_birth_date}


# ---- rules ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ValueRule:
    """One value condition of one type.

    match "search": the pattern may be anywhere in the value, between not_before/not_after boundaries, and every
    hit is checked by the validator until one passes (built-in rules). match "full": the whole value must match
    (rules people add; the meaning POST /rules/sensitive/test shows).
    """

    type_id: str
    id: str
    match: str
    pattern: str
    not_before: str | None = None
    not_after: str | None = None
    validator: str | None = None
    contains: str | None = None

    @property
    def python(self) -> re.Pattern:
        return _python_regex(self.match, self.pattern, self.not_before, self.not_after)

    @property
    def vrl_regex(self) -> str:
        """The regex for VRL's match/parse_regex_all: boundaries consumed (Rust has no look-around)."""
        if self.match == "full":
            return "^(?:" + self.pattern + ")$"
        before = "(?:^|" + _negate(self.not_before) + ")" if self.not_before else ""
        after = "(?:" + _negate(self.not_after) + "|$)" if self.not_after else ""
        return before + "(?:" + self.pattern + ")" + after

    def hit(self, text: str) -> bool:
        if self.contains and self.contains not in text:
            return False
        if self.match == "full":
            return self.python.fullmatch(text) is not None
        if self.validator is None:
            return self.python.search(text) is not None
        check = _VALIDATE[self.validator]
        return any(check(m) for m in self.python.finditer(text))


@lru_cache(maxsize=512)
def _python_regex(match: str, pattern: str, not_before: str | None, not_after: str | None) -> re.Pattern:
    if match == "full":
        return compile_pattern(pattern)
    before = "(?<!" + not_before + ")" if not_before else ""
    after = "(?!" + not_after + ")" if not_after else ""
    _builtin_pattern(pattern)
    # The group keeps the boundary on every top-level alternative.
    return re.compile(before + "(?:" + pattern + ")" + after)


@dataclass(frozen=True)
class Ruleset:
    """The rules one engine applies: built-in types plus saved Data Types rules, with types turned off removed.

    types: every type with `enabled`, its field names and value rules (the form the version hash is taken over).
    names: name_key → ids of the enabled types that field name means. value_rules: the enabled types' value rules.
    skipped: saved rules some target cannot apply, with the targets (code_scan, csv_upload, syslog, kafka) and why.
    user_names: name_key → ids of the enabled types a person declared that field name for (a saved field rule, or a
    name added to a built-in field rule). Code scans report these as declared, without the context checks they apply
    to built-in names (a bare `name` outside a person type).
    """

    version: str
    types: tuple[dict, ...]
    names: dict[str, frozenset[str]]
    value_rules: tuple[ValueRule, ...]
    enabled: frozenset[str]
    skipped: tuple[dict, ...] = ()
    # compound taint-source names: ((rule name words, type id), ...), and builtin.json "compound" (carriers, stop)
    sequences: tuple[tuple[tuple[str, ...], str], ...] = ()
    carriers: frozenset[str] = frozenset()
    stop: frozenset[str] = frozenset()
    user_names: dict[str, frozenset[str]] = field(default_factory=dict)
    # (rule name words, type id) of names a rule marked exact: they still take part in compound matching, but a span
    # they win yields nothing (blocking, not dropping: a neighbouring type must not win the words they cover)
    exact_sequences: tuple[tuple[tuple[str, ...], str], ...] = ()

    @property
    def type_ids(self) -> list[str]:
        return [t["id"] for t in self.types]

    def field_types(self, name: Any) -> frozenset[str]:
        return self.names.get(name_key(name), frozenset())

    def user_types(self, name: Any) -> frozenset[str]:
        """Types a person declared this exact field name for (no compound names): a subset of field_types."""
        return self.user_names.get(name_key(name), frozenset())

    def source_types(self, name: Any, declared_type: Any = None) -> frozenset[str]:
        """Types a request field name means for a taint source: the exact name (field_types), else a compound one.

        Compound: the name's words end with a rule name's words, only carrier words after them (newEmail, userPhone,
        phone_no, mobileNo, emailAddress, ownerEmails). Not when a stop word stands outside the matched words
        (emailVerified, phoneCountryCode, emailSentAt) or the declared type is boolean or numeric. Where two rule
        names match, the one covering more words wins; one inside another's carriers is dropped (emailAddr: email).
        Only taint sources use this; log detection, the VRL and spec classification keep exact names.
        """
        exact = self.field_types(name)
        if exact or not (self.sequences or self.exact_sequences):
            return exact
        if declared_type is not None and re.sub(r"\W", "", str(declared_type).rsplit(".", 1)[-1].lower()) in NON_TEXT_TYPES:
            return frozenset()
        words = name_words(name)
        if len(words) < 2:
            return frozenset()
        spans = []
        for rule, type_id, blocked in [*((r, t, False) for r, t in self.sequences),
                                       *((r, t, True) for r, t in self.exact_sequences)]:
            n = len(rule)
            for start in range(len(words) - n + 1):
                found = words[start:start + n]
                if found[:-1] != rule[:-1] or found[-1] not in (rule[-1], rule[-1] + "s"):
                    continue
                end = start + n
                while end < len(words) and (words[end] in self.carriers or words[end].isdigit()):
                    end += 1
                if end != len(words):
                    continue
                spans.append((start, start + n, type_id, blocked))
        if not spans:
            return frozenset()
        # the widest match: emailAddress is email, not address; userEmailAddr is email (addr is its carrier)
        first = min(s[0] for s in spans)
        best = [s for s in spans if s[0] == first]
        widest = max(s[1] - s[0] for s in best)
        best = [s for s in best if s[1] - s[0] == widest]
        start, end = best[0][0], best[0][1]
        if any(w in self.stop for i, w in enumerate(words) if not start <= i < end):
            return frozenset()
        # An exact rule's span is chosen like any other, then yields nothing: no narrower or later span stands in
        # (emailAddress with email exact is not an address).
        return frozenset(type_id for _, _, type_id, blocked in best if not blocked)

    def value_types(self, text: str, *, search: bool = True) -> set[str]:
        """Types whose value rules hit `text`. search False: only whole-value rules (a JSON float leaf)."""
        return {r.type_id for r in self.value_rules if (search or r.match == "full") and r.hit(text)}


@lru_cache(maxsize=1)
def _builtin_text() -> str:
    return resources.files(__package__).joinpath("builtin.json").read_text(encoding="utf-8")


def builtin() -> dict:
    """builtin.json, checked (schema, unique ids and labels, field names that mean one type, patterns, validators)."""
    doc = json.loads(_builtin_text())
    _check_builtin(doc)
    return doc


def _check_builtin(doc: dict) -> None:
    if doc.get("schema") != SCHEMA or doc.get("normalize") != NORMALIZE or doc.get("validators") != list(VALIDATORS):
        raise ValueError("builtin.json: unknown schema, normalize or validators")
    ids, labels, keys = set(), set(), {}
    for t in doc["types"]:
        if t["id"] in ids or t["label"] in labels:
            raise ValueError("builtin.json: duplicate type " + t["id"])
        if t["category"] not in CATEGORIES or t["sensitivity"] not in SENSITIVITIES:
            raise ValueError("builtin.json: category or sensitivity of " + t["id"])
        ids.add(t["id"]); labels.add(t["label"])
        for field_name in t["fields"]:
            key = name_key(field_name)
            if keys.setdefault(key, t["id"]) != t["id"]:
                raise ValueError(f"builtin.json: field name {field_name} means both {keys[key]} and {t['id']}")
        for v in t["values"]:
            if v.get("validator") not in (None, *VALIDATORS):
                raise ValueError("builtin.json: unknown validator " + str(v.get("validator")))
            for side in ("not_before", "not_after"):
                if v.get(side):
                    _negate(v[side])
            _builtin_pattern(v["pattern"])
    for type_id, extra in ((doc.get("compound") or {}).get("names") or {}).items():
        if type_id not in ids:
            raise ValueError("builtin.json: compound names for unknown type " + type_id)
        for field_name in extra:
            if keys.get(name_key(field_name), type_id) != type_id:
                raise ValueError(f"builtin.json: compound name {field_name} is a field name of {keys[name_key(field_name)]}")


def _hash(doc: Any) -> str:
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def builtin_rule_defaults() -> dict[str, dict]:
    """Editable field/value rules, with stable ids and the value validators kept as metadata."""
    rules = {}
    for t in builtin()["types"]:
        rules[f"builtin:{t['id']}:field"] = {"type_id": t["id"], "mode": "field", "names": list(t["fields"]),
                                             "pattern": None, "enabled": True}
        for i, value in enumerate(t["values"]):
            rid = f"builtin:{t['id']}:value" + (f":{value['id']}" if i else "")
            rules[rid] = {"type_id": t["id"], "mode": "value", "names": [], "pattern": value["pattern"],
                          "enabled": True, "value_id": value["id"], "validator": value.get("validator")}
    return rules


def _mandatory_groups(nodes) -> set[int]:
    groups = set()
    for op, arg in nodes:
        if op == _constants.SUBPATTERN:
            if arg[0] is not None:
                groups.add(arg[0])
            groups.update(_mandatory_groups(arg[-1]))
        elif op == _constants.BRANCH:
            groups.update(set.intersection(*(_mandatory_groups(branch) for branch in arg[1])))
        elif op in (_constants.MAX_REPEAT, _constants.MIN_REPEAT) and arg[0] > 0:
            groups.update(_mandatory_groups(arg[2]))
    return groups


def clean_builtin_overrides(overrides: dict | None) -> dict[str, dict]:
    """Validate replacements; sending the original content removes a saved override.

    A field rule may carry `exact: true` (its names match only as the whole field name: no compound taint-source
    names such as userEmail). It is kept only when true, so an override without it reads as before.
    """
    if overrides is None:
        return {}
    if not isinstance(overrides, dict) or len(overrides) > 100:
        raise ValueError("Use a map of at most 100 built-in rule overrides.")
    defaults, result = builtin_rule_defaults(), {}
    for rid, change in overrides.items():
        if rid not in defaults or not isinstance(change, dict) or set(change) - {"names", "pattern", "enabled", "exact"}:
            raise ValueError("Unknown built-in rule or unsupported override fields: " + str(rid))
        original = defaults[rid]
        rule = {k: change.get(k, original[k]) for k in ("names", "pattern", "enabled")}
        if not isinstance(rule["enabled"], bool):
            raise ValueError("The rule's enabled flag must be boolean.")
        if not isinstance(change.get("exact", False), bool):
            raise ValueError("The rule's exact flag must be boolean.")
        names = rule["names"]
        if not isinstance(names, list) or len(names) > 100 or any(
                not isinstance(n, str) or not name_key(n) or len(n) > 100 for n in names):
            raise ValueError("Use up to 100 field names of 1–100 characters.")
        rule["names"] = list(dict.fromkeys(n.strip() for n in names))
        if original["mode"] == "field":
            if not rule["names"] or rule["pattern"] is not None:
                raise ValueError("A built-in field rule needs field names and no value pattern.")
        else:
            if rule["names"]:
                raise ValueError("A built-in value rule cannot contain field names.")
            pattern = rule["pattern"]
            # Only bundled, reviewed patterns bypass the bounded grammar used for user input.
            compiled = _builtin_pattern(pattern) if pattern == original["pattern"] else compile_pattern(pattern)
            if pattern != original["pattern"]:
                try:  # detection puts a boundary in front, where Python refuses a global flag such as (?i)
                    re.compile("x(?:" + pattern + ")")
                except re.error:
                    raise ValueError("Put flags on a group such as (?i:...), not at the start of the pattern.") from None
                # A pattern whose shortest match is empty (a digit run with *, a word boundary) would mark every value.
                if _parser.parse(pattern).getwidth()[0] == 0:
                    raise ValueError("The pattern must not match empty text.")
            required = {"card_luhn": {"c"}, "kr_birth_date": {"y", "m", "d", "g"}}.get(original.get("validator"), set())
            if not required.issubset(compiled.groupindex):
                raise ValueError("Keep the validator's named capture groups: " + ", ".join(sorted(required)))
            if required and not {compiled.groupindex[name] for name in required}.issubset(_mandatory_groups(_parser.parse(pattern, 0))):
                raise ValueError("The validator's named capture groups must occur in every matching alternative.")
        if rule != {k: original[k] for k in rule} or original["mode"] == "field" and change.get("exact"):
            result[rid] = rule
        if original["mode"] == "field" and change.get("exact"):  # value rules ignore it
            rule["exact"] = True
    return result


def effective(payload: dict | None = None) -> Ruleset:
    """The built-in types joined with a saved Data Types payload (ops.sensitive_rules), or built-in only for None.

    payload: {"enabled_types": [type id], "custom_rules": [{type_id, mode: field|value, names, pattern, enabled, exact}],
    "builtin_overrides": {rule id: {names, pattern, enabled, exact}},
    "custom_types": [{id, label, category}] (optional, code-worker's custom_<name> types)}. Rules of unknown types,
    turned-off rules and patterns outside compile_pattern are left out and listed in `skipped`.
    """
    return _effective(json.dumps(payload, sort_keys=True) if isinstance(payload, dict) else "null")


@lru_cache(maxsize=32)
def _effective(payload_text: str) -> Ruleset:
    payload = json.loads(payload_text)
    doc = builtin()
    types = [{"id": t["id"], "label": t["label"], "category": t["category"], "sensitivity": t["sensitivity"],
              "origin": "builtin", "fields": list(t["fields"]),
              "values": [{**v, "match": "search", "origin": "builtin"} for v in t["values"]]}
             for t in doc["types"]]
    skipped: list[dict] = []
    builtin_keys = {t["id"]: {name_key(n) for n in t["fields"]} for t in doc["types"]}
    declared: dict[str, set[str]] = {}  # type id → name_key of the field names a person declared for it
    exact_keys: dict[str, set[str]] = {}  # type id → name_key of names a rule marked exact (no compound names)
    exact_builtin: set[str] = set()  # types whose built-in field rule is exact: builtin.json's extra names block too
    if isinstance(payload, dict):
        known = {t["id"] for t in types}
        defaults = builtin_rule_defaults()
        for rid, change in (payload.get("builtin_overrides") or {}).items():
            try:
                override = clean_builtin_overrides({rid: change}).get(rid)
            except ValueError as e:
                skipped.append({"rule": rid, "engines": ["code_scan", "csv_upload", "syslog", "kafka"], "reason": str(e)})
                continue
            if override is None:
                continue
            definition = defaults[rid]
            target = next(t for t in types if t["id"] == definition["type_id"])
            if definition["mode"] == "field":
                target["fields"] = list(override["names"]) if override["enabled"] else []
                declared.setdefault(target["id"], set()).update(
                    name_key(n) for n in target["fields"] if name_key(n) not in builtin_keys[target["id"]])
                if override.get("exact") and target["fields"]:
                    exact_keys.setdefault(target["id"], set()).update(name_key(n) for n in target["fields"])
                    exact_builtin.add(target["id"])
            else:
                value = next(v for v in target["values"] if v["id"] == definition["value_id"])
                if not override["enabled"]:
                    target["values"].remove(value)
                elif override["pattern"] != value["pattern"]:
                    value["pattern"] = override["pattern"]
                    value.pop("contains", None)  # the old literal shortcut may not occur in the replacement
        for item in payload.get("custom_types") or []:
            if (isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"] not in known
                    and re.fullmatch(r"custom_[a-z0-9_]{1,56}", item["id"]) and item.get("category") in CATEGORIES):
                types.append({"id": item["id"], "label": str(item.get("label") or item["id"].upper()),
                              "category": item["category"], "sensitivity": "high", "origin": "custom",
                              "fields": [], "values": []})
                known.add(item["id"])
        by_id = {t["id"]: t for t in types}
        for i, rule in enumerate(payload.get("custom_rules") or [], start=1):
            ref = f"rule_{i}"
            if not isinstance(rule, dict) or rule.get("type_id") not in by_id:
                skipped.append({"rule": ref, "engines": ["code_scan", "csv_upload", "syslog", "kafka"], "reason": "unknown data type"})
                continue
            if not rule.get("enabled", True):
                continue
            target = by_id[rule["type_id"]]
            if rule.get("mode") == "field":
                names = [n for n in rule.get("names") or [] if isinstance(n, str) and name_key(n)]
                target["fields"].extend(n for n in names if n not in target["fields"])
                declared.setdefault(target["id"], set()).update(name_key(n) for n in names)
                if rule.get("exact") is True and names:
                    exact_keys.setdefault(target["id"], set()).update(name_key(n) for n in names)
            elif rule.get("mode") == "value" and rule.get("pattern"):
                try:
                    compile_pattern(rule["pattern"])
                except ValueError as e:
                    skipped.append({"rule": ref, "engines": ["csv_upload", "syslog", "kafka"], "reason": str(e)})
                    continue
                target["values"].append({"id": ref, "pattern": rule["pattern"], "match": "full", "origin": "custom"})
                skipped.append({"rule": ref, "engines": ["code_scan"],
                                "reason": "code and spec scans see field declarations, not values"})
        enabled_ids = payload.get("enabled_types")
        enabled = set(enabled_ids) if isinstance(enabled_ids, list) else {t["id"] for t in types}
        # custom types are on unless the payload lists types and leaves them out
        enabled |= {t["id"] for t in types if t["origin"] == "custom" and not isinstance(enabled_ids, list)}
    else:
        enabled = {t["id"] for t in types}
    for t in types:
        t["enabled"] = t["id"] in enabled
    # A declared name that is also a built-in name of the type leaves `types` as it was, yet scans now report it as
    # declared: only those enter the hash, so every other ruleset keeps the version it had.
    hidden = {type_id: sorted(keys & builtin_keys.get(type_id, set())) for type_id, keys in declared.items()
              if keys & builtin_keys.get(type_id, set())}
    # Exact rules change only compound taint-source names, which `types` does not show: they enter the hash only when
    # some rule is exact, so a payload without one keeps its version.
    exact = {type_id: sorted(keys) for type_id, keys in sorted(exact_keys.items()) if keys}
    version = _hash({"schema": SCHEMA, "normalize": NORMALIZE, "types": types,
                     **({"user_fields": hidden} if hidden else {}), **({"exact_fields": exact} if exact else {})})
    names: dict[str, set[str]] = {}
    user_names: dict[str, set[str]] = {}
    rules: list[ValueRule] = []
    for t in types:
        if not t["enabled"]:
            continue
        for field_name in t["fields"]:
            names.setdefault(name_key(field_name), set()).add(t["id"])
        for key in declared.get(t["id"], ()):
            user_names.setdefault(key, set()).add(t["id"])
        for v in t["values"]:
            rules.append(ValueRule(t["id"], v["id"], v["match"], v["pattern"], v.get("not_before"),
                                   v.get("not_after"), v.get("validator"), v.get("contains")))
    compound = doc.get("compound") or {}
    # exact_only holds for every rule name, built-in or saved: a saved `id` must not make userId and orderId personal
    exact_only = {name_key(n) for n in compound.get("exact_only", [])}
    extra = compound.get("names") or {}
    # A name a rule marked exact (for its own type only) moves to exact_sequences: it still claims the words it covers
    # in a compound name but gives no type there. builtin.json's extra names of the type (email: mail_address) move
    # too when the built-in field rule itself is exact; a saved exact rule leaves the type's built-in names alone.
    blocked = {(name_words(field_name), t["id"]) for t in types if t["enabled"]
               for field_name in [*(f for f in t["fields"] if name_key(f) in exact_keys.get(t["id"], ())),
                                  *(extra.get(t["id"], []) if t["id"] in exact_builtin else [])]
               if name_words(field_name) and name_key(field_name) not in exact_only}
    sequences = {(name_words(field_name), t["id"]) for t in types if t["enabled"]
                 for field_name in [*(f for f in t["fields"] if name_key(f) not in exact_keys.get(t["id"], ())),
                                    *extra.get(t["id"], [])]
                 if name_words(field_name) and name_key(field_name) not in exact_only} - blocked
    return Ruleset(version, tuple(copy.deepcopy(types)), {k: frozenset(v) for k, v in names.items()},
                   tuple(rules), frozenset(t["id"] for t in types if t["enabled"]), tuple(skipped),
                   tuple(sorted(sequences)), frozenset(compound.get("carriers", [])), frozenset(compound.get("stop", [])),
                   {k: frozenset(v) for k, v in user_names.items()}, tuple(sorted(blocked)))


# ---- code-worker rule file (A) ------------------------------------------------------------------------------------


def code_worker_config(payload: dict | None) -> tuple[dict, list[dict]]:
    """A saved Data Types payload in the form code-worker reads (`-rules` file, settings.privacy, rules_snapshot).

    The screen form is {enabled_types, custom_rules:[{type_id, mode, names, pattern, enabled}], builtin_overrides}; code-worker's is
    {enabled_types, custom_types, rules:[{id, type, mode, names, path, pattern, api, location, enabled}], ...}.
    Returns (config, not carried): value rules are carried as value rules, but code-worker never applies them
    (field declarations have no values), so they are listed too.
    """
    if not isinstance(payload, dict):
        return {}, []
    config: dict[str, Any] = {}
    if isinstance(payload.get("enabled_types"), list):
        config["enabled_types"] = list(dict.fromkeys(payload["enabled_types"]))
    if payload.get("custom_types"):
        config["custom_types"] = copy.deepcopy(payload["custom_types"])
    rules, skipped = [], []
    for i, rule in enumerate(payload.get("custom_rules") or [], start=1):
        ref = f"rule_{i}"
        mode = rule.get("mode")
        rules.append({"id": ref, "type": rule.get("type_id"), "mode": mode,
                      "names": list(rule.get("names") or []) if mode == "field" else [],
                      "path": "", "pattern": (rule.get("pattern") or "") if mode == "value" else "",
                      "api": "*", "location": "any", "enabled": bool(rule.get("enabled", True))})
        if mode == "value":
            skipped.append({"rule": ref, "engines": ["code_scan"],
                            "reason": "code and spec scans see field declarations, not values"})
    defaults = builtin_rule_defaults()
    for rid, change in clean_builtin_overrides(payload.get("builtin_overrides")).items():
        definition = defaults[rid]
        if definition["mode"] == "field":
            rules.append({"id": "builtin:" + definition["type_id"], "type": definition["type_id"], "mode": "builtin",
                          "names": change["names"], "pattern": "", "path": "", "api": "*", "location": "any",
                          "enabled": change["enabled"]})
        else:
            skipped.append({"rule": rid, "engines": ["code_scan"], "reason": "code and spec scans see field declarations, not values"})
    if rules:
        config["rules"] = rules
    return config, skipped


def field_names(type_id: str) -> list[str]:
    """Built-in field names of one type, in builtin.json order."""
    return next(list(t["fields"]) for t in builtin()["types"] if t["id"] == type_id)


def type_ids() -> list[str]:
    return [t["id"] for t in builtin()["types"]]


# ---- data impact (API priority) -----------------------------------------------------------------------------------

IMPACTS = ("high", "medium", "low")
_HIGH_TYPES = frozenset({"rrn", "foreign_id", "driver_license", "passport"})


@lru_cache(maxsize=1)
def _default_impacts() -> tuple[tuple[str, str], ...]:
    # Classifier sensitivity and the type label are not impact ratings.
    result = {"credential": "high"}
    for t in builtin()["types"]:
        if t["category"] == "credential" or t["id"] in _HIGH_TYPES:
            result[t["id"]] = "high"
        elif t["category"] in ("personal", "financial"):
            result[t["id"]] = "medium"
    return tuple(result.items())


def default_impacts() -> dict[str, str]:
    """Data impact of each type for API priority when Data Types sets none. A type left out is unknown."""
    return dict(_default_impacts())


def impact_overrides(payload: dict | None, *, strict: bool = False) -> dict[str, str]:
    """The `impacts` of a saved Data Types payload: {built-in type id: high|medium|low}, only types people changed.

    A payload without `impacts` has none. strict (saving): an unknown type id or level raises ValueError. Otherwise
    those entries are left out, as effective() leaves out rules of unknown types.
    """
    value = payload.get("impacts") if isinstance(payload, dict) else None
    if value is None:
        return {}
    if not isinstance(value, dict):
        if strict:
            raise ValueError("impacts must map data type ids to high, medium or low")
        return {}
    known, out = set(type_ids()), {}
    for type_id, level in value.items():
        if type_id not in known:
            if strict:
                raise ValueError(f"unknown data type: {type_id}")
        elif level not in IMPACTS:
            if strict:
                raise ValueError(f"impact of {type_id} must be high, medium or low")
        else:
            out[type_id] = level
    return out


# ---- shared cases ------------------------------------------------------------------------------------------------

ENGINES = ("code", "log_upload", "stream")


@dataclass(frozen=True)
class Case:
    """One expanded case. kind field: `text` is a field name; value: a JSON string value; body: a whole body.
    expect: engine → sorted type ids, for the engines that run it (code runs field cases only)."""

    group: str  # builtin or custom
    kind: str
    name: str
    text: str
    expect: dict[str, tuple[str, ...]]
    why: str = ""


def expand_cases(doc: dict) -> list[Case]:
    """The shared cases (already parsed: sade-common does not read YAML)."""
    if doc.get("schema") != 1:
        raise ValueError("cases.yaml: unknown schema")
    out: list[Case] = []

    def add(group, kind, entry, default, key):
        item = entry if isinstance(entry, dict) else {key: entry}
        text = str(item[key])
        want = tuple(sorted(item.get("expect", default)))
        engines = ENGINES if kind == "field" else ENGINES[1:]
        expect = {e: tuple(sorted(item[e])) if e in item else want for e in engines}
        name = item.get("name") if kind == "body" else f"{kind} {text!r}"
        out.append(Case(group, kind, str(name), text, expect, str(item.get("why", ""))))

    for type_id, spec in doc["types"].items():
        for entry in spec.get("fields", []):
            add("builtin", "field", entry, [type_id], "name")
        for entry in spec.get("no_fields", []):
            add("builtin", "field", entry, [], "name")
        for entry in spec.get("values", []):
            add("builtin", "value", entry, [type_id], "value")
        for entry in spec.get("no_values", []):
            add("builtin", "value", entry, [], "value")
    for entry in doc.get("bodies", []):
        add("builtin", "body", entry, [], "body")
    custom = doc.get("custom") or {}
    for kind, key in (("field", "name"), ("value", "value"), ("body", "body")):
        for entry in custom.get(kind + "s", []):
            add("custom", kind, entry, [], key)
    return out


def case_body(case: Case) -> str:
    """The body a log engine reads for a case."""
    if case.kind == "field":
        return json.dumps({case.text: "-"}, ensure_ascii=False)
    if case.kind == "value":
        return json.dumps({"memo": case.text}, ensure_ascii=False)
    return case.text
