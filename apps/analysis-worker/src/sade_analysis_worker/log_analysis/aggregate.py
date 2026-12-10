"""Build log_inventory and log_flow documents from rows already grouped in ClickHouse.

Kept free of I/O so the rules can be tested with plain lists.
"""
import ipaddress
import json
import os
import re
import urllib.parse
from datetime import datetime, timezone

# One rule for log analysis and the Mapper, so API keys match (mapping_rules.md).
from sade_common.paths import ID_SEGMENT
from sade_analysis_worker.mapping.hosts import is_address

DB_PORTS = {5432: "postgresql", 3306: "mysql", 1521: "oracle", 1433: "mssql", 27017: "mongodb", 6379: "redis",
            9200: "elasticsearch", 9300: "elasticsearch", 9042: "cassandra", 11211: "memcached", 26257: "cockroachdb",
            7687: "neo4j", 5984: "couchdb"}
# Words in a destination name (or a service.type) that mean a database: whole words, so `cart-db`, `orders-postgres`
# and `postgresql-main` match and `pgadmin`, `dbeaver-ui` do not. System None: a database of unknown kind.
DB_NAMES = [("postgres", "postgresql"), ("postgresql", "postgresql"), ("pg", "postgresql"), ("pgsql", "postgresql"),
            ("mysql", "mysql"), ("maria", "mysql"), ("mariadb", "mysql"), ("oracle", "oracle"), ("mssql", "mssql"),
            ("sqlserver", "mssql"), ("mongo", "mongodb"), ("mongodb", "mongodb"), ("redis", "redis"),
            ("elastic", "elasticsearch"), ("elasticsearch", "elasticsearch"), ("opensearch", "elasticsearch"),
            ("cassandra", "cassandra"), ("memcache", "memcached"), ("memcached", "memcached"),
            ("cockroach", "cockroachdb"), ("cockroachdb", "cockroachdb"), ("neo4j", "neo4j"), ("couchdb", "couchdb"),
            ("clickhouse", "clickhouse"), ("influxdb", "influxdb"), ("db", None), ("database", None)]
# One regex for Python and ClickHouse (run.py): no backslashes, so it goes into SQL text unchanged.
DB_NAME_RE = "(^|[^a-z0-9])(" + "|".join(sorted({w for w, _ in DB_NAMES}, key=len, reverse=True)) + ")([^a-z]|$)"
# service.type values that mark a gateway or proxy log (lower case). Shared with run.py.
GATEWAY_TYPES = ("gateway", "proxy", "ingress", "lb", "load_balancer", "loadbalancer")
MAX_IPS = 100
# A path position with more different values than this (same service, method and leading path) is an ID position:
# short IDs no pattern can tell from words (cus_NffrFeUfNV2Hib, dQw4w9WgXcQ, jane.doe) become {id} by their number.
ID_MIN_VALUES = int(os.environ.get("SADE_LOG_ID_MIN_VALUES", "20"))
MAX_ID_EXAMPLES = 3


def path_template(path: str) -> str:
    """Segments that look like identifiers become {id}: numbers, UUIDs, long hex and long tokens with digits."""
    return "/".join("{id}" if ID_SEGMENT.match(seg) else seg for seg in path.split("/"))


# A {name} segment: {id} from the ID rules, or a parameter of the service's own route (http.route, run.OWN_ROUTE).
PARAM_SEGMENT = re.compile(r"\{[^/{}]*\}")


def api_key(service: str, method: str, template: str) -> str:
    return f"{service}:{method}:{PARAM_SEGMENT.sub('{}', template)}"


def _is_param(segment: str) -> bool:
    return segment.startswith("{") and segment.endswith("}")


IdRules = set[tuple[str, str, tuple[str, ...]]]
# A file name keeps its type when its position becomes an ID: /invoices/INV-77.pdf → /invoices/{id}.pdf, so the
# static-file and probe rules (and the Mapper's /invoices/{}.pdf) still see what was served.
FILE_EXT = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt|csv|tsv"
    r"|xlsx?|docx?|pptx?|hwpx?|json|xml|html?|zip|tar|gz|tgz|rar|7z|php\d?|asp|aspx|jsp|do|action|cgi|pl|bak|old"
    r"|orig|sql|ini|conf|cfg|swp|log)$", re.IGNORECASE)


def _as_id(segment: str) -> str:
    m = FILE_EXT.search(segment)
    return "{id}" + m.group(0) if m and m.start() > 0 else "{id}"


def learn_id_rules(keys, limit: int | None = None) -> IdRules:
    """ID positions found by counting values. keys: (service, method, template) of every counted row. Position i of
    the paths with the same service, method and segments before i (as already collapsed) holds more than `limit`
    different values ("" and {id} not counted) → that position is {id} (a file type kept: {id}.pdf). Positions are
    settled left to right, so /tenants/<many>/users/<many> collapses both. Returns {(service, method, leading
    segments)}; collapse() applies them to one path, so path_counts reads a raw path the way Inventory did."""
    limit = ID_MIN_VALUES if limit is None else limit
    paths = [(service, method, template.split("/")) for service, method, template in set(keys)]
    rules: IdRules = set()
    for i in range(1, max((len(segs) for _, _, segs in paths), default=0)):
        values: dict[tuple, set[str]] = {}
        for service, method, segs in paths:
            if len(segs) > i and segs[i] != "" and not _is_param(segs[i]):
                values.setdefault((service, method, tuple(segs[:i])), set()).add(segs[i])
        found = {key for key, seen in values.items() if len(seen) > limit}
        rules |= found
        for service, method, segs in paths:
            if len(segs) > i and segs[i] != "" and not _is_param(segs[i]) and (service, method, tuple(segs[:i])) in found:
                segs[i] = _as_id(segs[i])
    return rules


def collapse(service: str, method: str, template: str, rules: IdRules) -> str:
    """A path template with the learned ID positions (learn_id_rules) as {id}."""
    if not rules:
        return template
    segs = template.split("/")
    for i in range(1, len(segs)):
        if segs[i] != "" and not _is_param(segs[i]) and (service, method, tuple(segs[:i])) in rules:
            segs[i] = _as_id(segs[i])
    return "/".join(segs)


def api_template(service: str, method: str, path: str, rules: IdRules | None = None) -> str:
    """The Inventory's template of one raw path: ID-looking segments, then the counted ID positions."""
    return collapse(service, method, path_template(path), rules or set())


# Values shown as examples of a counted ID position may be personal: these forms become a marker.
EXAMPLE_MASKS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "[token]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email]"),
    (re.compile(r"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-?[1-4]\d{6}"), "[rrn]"),
    (re.compile(r"[3-6]\d{3}(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}"), "[card]"),
    (re.compile(r"(?:\+?82[- ]?)?0?1[016789][- ]?\d{3,4}[- ]?\d{4}"), "[phone]"),
]
MAX_EXAMPLE = 40


def mask_example(value: str) -> str:
    """One example value of an ID position, safe to show: personal forms masked, long values cut."""
    text = urllib.parse.unquote(value)
    masked = text
    for pattern, marker in EXAMPLE_MASKS:
        masked = pattern.sub(marker, masked)
    out = masked if masked != text else value
    return out if len(out) <= MAX_EXAMPLE else out[:MAX_EXAMPLE] + "…"


def iso_seconds(value: str) -> str:
    """'2026-10-30 01:35:09.123' (UTC) → '2026-10-30T01:35:09Z'."""
    return value.replace(" ", "T")[:19] + "Z"


def iso_utc(value: str) -> str:
    """Preserve ClickHouse event precision in the inventory and its comparison window."""
    timestamp = datetime.fromisoformat(value)
    timestamp = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp.astimezone(timezone.utc)
    return timestamp.isoformat().replace("+00:00", "Z")


def gateway_prefixes(pairs: list[dict]) -> dict[str, str]:
    """Prefix a gateway adds to a service's paths, learned from requests found in both logs (run.PAIRS:
    /api/orders/1 at the gateway, /orders/1 in the service's own log → "/api"). Kept only when at least two thirds
    of the service's matched requests with different paths show the same prefix."""
    found: dict[str, dict[str, int]] = {}
    total: dict[str, int] = {}
    for p in pairs:
        service, gpath, opath, n = p["service"], p["gateway_path"], p["own_path"], int(p["n"])
        total[service] = total.get(service, 0) + n
        if opath.startswith("/") and len(gpath) > len(opath) and gpath.endswith(opath):
            prefix = gpath[:-len(opath)]
            if prefix.startswith("/") and not prefix.endswith("/"):
                found.setdefault(service, {})[prefix] = found.setdefault(service, {}).get(prefix, 0) + n
    out = {}
    for service, counts in found.items():
        prefix, n = max(counts.items(), key=lambda kv: kv[1])
        if n * 3 >= total[service] * 2:
            out[service] = prefix
    return out


def choose_rows(rows: list[dict], prefixes: dict[str, str] | None = None) -> list[dict]:
    """Rows to count (run.INVENTORY; `observed` 1 = the service's own log, 2 = a gateway in front of it, 3 = a caller's
    outbound-call log; `mode` count/guess/drop, `drop` = matched duplicates, returned only for client_ips).
    "guess" rows could not be matched request by request (no IDs on them or on the closer log), so one kind of log is
    chosen: a gateway row is "guess" only when its service has a log of its own, so it is left out (its path may carry
    the gateway prefix); a caller row counts only for APIs (service, method, path template) no own or gateway row has.
    The rule needs no other rows of the service, so path_counts can apply it to one API's rows.
    Gateway rows of a service with a learned prefix get the service's own path."""
    prefixes = prefixes or {}
    kind = lambda r: int(r.get("observed") or 1)  # noqa: E731
    key = lambda r: api_key(r["service"], r["method"], path_template(r["path"]))  # noqa: E731
    out = [_strip_prefix(r, prefixes) for r in rows]
    kept = [r for r in out if r.get("mode", "count") == "count"]
    near = {key(r) for r in kept if kind(r) <= 2}
    return kept + [r for r in out if r.get("mode") == "guess" and kind(r) == 3 and key(r) not in near]


# Masked body values (deploy/vector/transforms/mask.yaml) and the field types of sade_common.fields.
MASKED_TYPES = {"<string>": "str", "<integer>": "int", "<number>": "num", "<boolean>": "bool", "": "str"}
MAX_BODY_FIELDS = 200


def body_shape(text: str) -> list[tuple[tuple[str, ...], str]]:
    """(field_path, type) of a masked JSON body, in the rows of sade_common.fields: the root is not a row, "[]" marks
    array items, a key the masking replaced (it looked like data) is "{key}". Not JSON: no rows."""
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return []
    out: dict[tuple[str, ...], str] = {}

    def add(value, path: tuple[str, ...]) -> None:
        kind = ("obj" if isinstance(value, dict) else "arr" if isinstance(value, list)
                else MASKED_TYPES.get(value, "unknown") if isinstance(value, str) else "unknown")
        out[path] = kind if out.get(path, kind) == kind else "unknown"
        walk(value, path)

    def walk(value, path: tuple[str, ...]) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                add(child, (*path, "{key}" if key == "[REDACTED_KEY]" else key))
        elif isinstance(value, list):
            for child in value:
                add(child, (*path, "[]"))

    walk(doc, ())
    return list(out.items())


def body_field_list(found: dict) -> list[dict]:
    """sade.body_fields from {(direction, status_code, field_path): type}: requests first, then by status and path."""
    rows = sorted(found.items(), key=lambda item: (item[0][0] != "request", item[0][1] or "", item[0][2]))
    return [{"direction": d, "status_code": s, "field_path": list(p), "type": t}
            for (d, s, p), t in rows[:MAX_BODY_FIELDS]]


def label_rows(rows: list[dict]) -> list[dict]:
    """Sensitive labels of the counted rows (run.INVENTORY `labels` = [[label, ...], [lines, ...]]) in the shape
    inventory() takes, so labels come from exactly the rows the API calls come from."""
    out = []
    for r in rows:
        names, counts = (r.get("labels") or [[], []])
        out += [{"service": r["service"], "method": r["method"], "path": r["path"], "label": name, "n": n}
                for name, n in zip(names, counts)]
    return out


def inventory(job_id: str, window: dict, rows: list[dict], labels: list[dict] = (),
              ips: dict[str, list[str]] | None = None, rules: IdRules | None = None) -> dict:
    """rows: service, method, path, status, calls, first_seen, last_seen (one per raw path and status).
    labels: service, method, path, label, n (lines of that raw path whose sade.detections has the label).
    ips: {api_key: [ip, ...]} (client_ips). An API with source IPs gets `sade.client_ips` ({ips: at most MAX_IPS,
    truncated}); one without gets no such field, so the Mapper keeps its service-level judgment (mapping_rules.md 11장).
    Every API gets `sade.sensitive_labels` ({label: lines}, `{}` when nothing was found).
    rules: ID positions counted over `rows` (learn_id_rules) unless given; the same rules must key `ips`
    (client_ips(..., rules)). An API with such a position gets `sade.id_examples` (a few of its values, masked).
    The probe and static filters run on the collapsed APIs.
    The document has the fields the Mapper reads and nothing else."""
    if rules is None:
        rules = learn_id_rules((r["service"], r["method"], path_template(r["path"])) for r in rows)
    apis = {}
    examples: dict[str, set[str]] = {}
    for r in rows:
        plain = path_template(r["path"])
        template = collapse(r["service"], r["method"], plain, rules)
        key = api_key(r["service"], r["method"], template)
        if template != plain:
            examples.setdefault(key, set()).update(
                a for a, b in zip(plain.split("/"), template.split("/")) if a != b)
        api = apis.setdefault(key, {
            "sade.api_key": key, "sade.service": r["service"], "http.request.method": r["method"],
            "sade.path_template": template, "sade.kind": "http", "sade.calls": 0, "sade.status_counts": {},
            "sade.first_seen": r["first_seen"], "sade.last_seen": r["last_seen"]})
        calls = int(r["calls"])
        api["sade.calls"] += calls
        if r.get("query_names"):
            api.setdefault("sade.query_parameters", set()).update(r["query_names"])
        if r.get("writers") and is_address(r["service"]):
            api.setdefault("sade.writers", set()).update(r["writers"])
        for direction, bodies in (("request", r.get("req_bodies")), ("response", r.get("res_bodies"))):
            status = r["status"] if direction == "response" and r["status"] not in ("", "0") else None
            for text in bodies or ():
                found = api.setdefault("sade.body_fields", {})
                for path, kind in body_shape(text):
                    key = (direction, status, path)
                    found[key] = kind if found.get(key, kind) == kind else "unknown"
        if r["status"] not in ("", "0"):
            api["sade.status_counts"][r["status"]] = api["sade.status_counts"].get(r["status"], 0) + calls
        # Log lines whose request carried credentials or did not (sade.auth, uploaded proxy logs); the values never.
        for name, column in (("credential", "auth_credential"), ("none", "auth_none")):
            if int(r.get(column) or 0):
                seen = api.setdefault("sade.auth_observed", {})
                seen[name] = seen.get(name, 0) + int(r[column])
        api["sade.first_seen"] = min(api["sade.first_seen"], r["first_seen"])
        api["sade.last_seen"] = max(api["sade.last_seen"], r["last_seen"])
    for r in labels:
        api = apis.get(api_key(r["service"], r["method"], api_template(r["service"], r["method"], r["path"], rules)))
        if api is not None and r["label"]:
            counts = api.setdefault("sade.sensitive_labels", {})
            counts[r["label"]] = counts.get(r["label"], 0) + int(r["n"])
    for key, found in (ips or {}).items():
        if key in apis and found:
            apis[key]["sade.client_ips"] = {"ips": sorted(found)[:MAX_IPS], "truncated": len(found) > MAX_IPS}
    for key, found in examples.items():
        apis[key]["sade.id_examples"] = sorted({mask_example(v) for v in found})[:MAX_ID_EXAMPLES]
    for api in apis.values():
        if "sade.query_parameters" in api:
            api["sade.query_parameters"] = sorted(api["sade.query_parameters"])
        if "sade.writers" in api:
            api["sade.writers"] = sorted(api["sade.writers"])
        if "sade.body_fields" in api:
            listed = body_field_list(api.pop("sade.body_fields"))
            if listed:
                api["sade.body_fields"] = listed
        api["sade.status_counts"] = dict(sorted(api["sade.status_counts"].items()))
        api["sade.sensitive_labels"] = dict(sorted(api.get("sade.sensitive_labels", {}).items()))
        api["sade.first_seen"] = iso_utc(api["sade.first_seen"])
        api["sade.last_seen"] = iso_utc(api["sade.last_seen"])
    ordered = sorted((a for a in apis.values() if not is_probe(a) and not is_static(a)),
                     key=lambda a: (a["sade.service"], a["sade.path_template"], a["http.request.method"]))
    return {"sade.job_id": job_id, "sade.window": window, "sade.apis": ordered}


# Paths scanners try on every site: dot files (/.env, /.git/config), path traversal, server-side script and backup
# extensions, WordPress, phpMyAdmin, CGI and appliance admin pages.
PROBE_PATH = re.compile(
    r"(^|/)\.[^/]|\.\.|\.(php\d?|asp|aspx|jsp|cgi|pl|bak|old|orig|sql|zip|tar|gz|tgz|rar|7z|ini|conf|cfg|swp|log)$"
    r"|(^|/)(wp-[^/]*|wordpress|phpmyadmin|pma|cgi-bin|xmlrpc|boaform|hnap1|server-status|solr|console)(/|$)",
    re.IGNORECASE)


# Files a web server hands out as they are: not APIs (the frontend's images, styles and scripts).
STATIC_PATH = re.compile(
    r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|txt)$",
    re.IGNORECASE)


# A file served per record (/invoices/{id}.pdf) or under /api/ (/api/export/users.txt) is a download API: it can
# carry personal data, so it stays.
API_SEGMENT = re.compile(r"(^|/)api(/|$)", re.IGNORECASE)


def is_static(api: dict) -> bool:
    """A static file served as it is (STATIC_PATH, GET or HEAD): not an API. Not when the path has {id} or /api/."""
    template = api["sade.path_template"]
    if "{id}" in template or API_SEGMENT.search(template):
        return False
    return api["http.request.method"] in ("GET", "HEAD") and bool(STATIC_PATH.search(template))


# Answers a scanner's probe gets from a site without that file. Any other answer (2xx, a redirect such as a JSP
# login's POST → 302, 401 or 403 of a page behind a login, 5xx) means something is there.
PROBE_MISSES = {400, 404, 405}


def is_probe(api: dict) -> bool:
    """A scanner's probe, not an API: a probe path (PROBE_PATH) that only ever got 400, 404 or 405. Probes that got
    any other answer (a 200 on /.env, a 302 or 401 on /login.jsp, a 500 on /wp-login.php) stay. Without status
    codes it stays."""
    statuses = [int(s) for s in api["sade.status_counts"] if s.isdigit()]
    if not statuses or any(s not in PROBE_MISSES for s in statuses):
        return False
    return bool(PROBE_PATH.search(api["sade.path_template"]))


# ── Requests a gateway answered itself (run.BASE `answered`) ──
# nginx in front of an app logs its own web pages, static files, redirects (http → https), error answers it gave
# without passing the request on (a 503 while it waits for a certificate, a 429 from its rate limit) and scanners'
# probes too. They are access-log traffic, not APIs: they leave sade.apis for sade.gateway_answered, and the
# Mapper keeps as an API only those that a code or spec API declares, plus the API-looking ones (mapping_rules.md 4장).
TRAFFIC_KINDS = ("redirect", "probe", "api", "static", "page")
REDIRECTS = {"301", "302", "303", "307", "308"}
WELL_KNOWN = re.compile(r"^/\.well-known/")
# Paths that ask for an API: an api, apis, graphql or gql segment, or a method that writes.
API_LIKE = re.compile(r"(^|/)(api|apis|graphql|gql)(/|$)", re.IGNORECASE)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Source and config files scanners ask for under /api (/api/config.js, /api/settings.py): a probe, not an API call.
SOURCE_FILE = re.compile(r"\.(js|mjs|cjs|ts|map|css|py|rb|go|java|ya?ml|toml|lock)$", re.IGNORECASE)
MAX_GATEWAY_ANSWERED = int(os.environ.get("SADE_LOG_MAX_GATEWAY_ANSWERED", "5000"))


def traffic_kind(method: str, path: str, status: str) -> str:
    """What a request the gateway answered itself was, in this order: a redirect (3xx); a static file
    (/.well-known/ such as ACME challenges); a scanner's probe (PROBE_PATH: /.env, /.git/config, *.php, or a literal
    `*` such as /api/v1/*); an API-looking request (API_LIKE or a method that writes: POST /api/graphql), except a
    source file read under it (GET /api/config.js: a probe); a static file (STATIC_PATH or another file type); else a
    web page. A data file under /api (/api/export/users.csv) stays "api"."""
    path = path.split("?", 1)[0]
    if status in REDIRECTS:
        return "redirect"
    if WELL_KNOWN.match(path):
        return "static"
    if PROBE_PATH.search(path) or "*" in path:
        return "probe"
    if API_LIKE.search(path) or method in WRITE_METHODS:
        return "probe" if method in ("GET", "HEAD") and SOURCE_FILE.search(path) else "api"
    if STATIC_PATH.search(path) or FILE_EXT.search(path):
        return "static"
    return "page"


def split_gateway_answered(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """run.INVENTORY rows → (rows of APIs, rows a gateway answered itself)."""
    keep, answered = [], []
    for r in rows:
        (answered if int(r.get("gateway_answered") or 0) else keep).append(r)
    return keep, answered


def gateway_answered(rows: list[dict], limit: int | None = None) -> dict:
    """sade.gateway_answered of log_inventory from the rows a gateway answered itself (split_gateway_answered).
    apis: one item per gateway service, method, path template (ID-looking segments as {id}, nothing learned by
    counting: the Mapper compares them with declared paths such as /uploads/news/{name}) and traffic kind, busiest
    first, at most `limit`. totals: calls per gateway service and kind over every row, also those past the limit."""
    limit = MAX_GATEWAY_ANSWERED if limit is None else limit
    items: dict[tuple, dict] = {}
    totals: dict[tuple[str, str], int] = {}
    for r in rows:
        kind = traffic_kind(r["method"], r["path"], r["status"])
        template = path_template(r["path"].split("?", 1)[0])
        calls = int(r["calls"])
        totals[(r["service"], kind)] = totals.get((r["service"], kind), 0) + calls
        item = items.setdefault((r["service"], r["method"], template, kind), {
            "sade.service": r["service"], "http.request.method": r["method"], "sade.path_template": template,
            "sade.traffic_kind": kind, "sade.calls": 0, "sade.status_counts": {},
            "sade.first_seen": r["first_seen"], "sade.last_seen": r["last_seen"]})
        item["sade.calls"] += calls
        if r["status"] not in ("", "0"):
            item["sade.status_counts"][r["status"]] = item["sade.status_counts"].get(r["status"], 0) + calls
        item["sade.first_seen"] = min(item["sade.first_seen"], r["first_seen"])
        item["sade.last_seen"] = max(item["sade.last_seen"], r["last_seen"])
    ordered = sorted(items.values(), key=lambda i: (-i["sade.calls"], i["sade.service"], i["sade.path_template"],
                                                   i["http.request.method"], i["sade.traffic_kind"]))
    for item in ordered:
        item["sade.status_counts"] = dict(sorted(item["sade.status_counts"].items()))
        item["sade.first_seen"] = iso_seconds(item["sade.first_seen"])
        item["sade.last_seen"] = iso_seconds(item["sade.last_seen"])
    return {
        "apis": ordered[:limit],
        "truncated": len(ordered) > limit,
        "totals": [{"sade.service": service, "sade.traffic_kind": kind, "sade.calls": calls}
                   for (service, kind), calls in sorted(totals.items())],
    }


def split_address(address: str, port: int) -> tuple[str, int]:
    """"cart:8080" → ("cart", 8080), "http://cart:8080/x" → ("cart", 8080): the host, as log_inventory reads it.
    A port column, when filled, wins over the port in the address."""
    address = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", address)
    if address.count(":") <= 1:
        address = address.split("/", 1)[0].rsplit("@", 1)[-1]
    host, sep, tail = address.rpartition(":")
    if sep and tail.isdigit() and host and ":" not in host:
        return host, port or int(tail)
    return address, port


def db_name(text: str) -> tuple[bool, str | None]:
    """(a database name?, its system). A word with a system wins over a plain `db`: `orders-db-postgres` → postgresql."""
    lowered = (text or "").lower()
    hits = [system for word, system in DB_NAMES if re.search(rf"(^|[^a-z0-9]){re.escape(word)}([^a-z]|$)", lowered)]
    if not hits:
        return False, None
    return True, next((s for s in hits if s), None)


def db_services(service_types: list[dict]) -> dict[str, str | None]:
    """Services whose own logs say they are a database (service.type postgresql, redis, ...): {service: system}."""
    out = {}
    for r in service_types:
        for value in r.get("types") or []:
            hit, system = db_name(value)
            if hit:
                out[r["service"]] = system or out.get(r["service"])
    return out


def destination_type(address: str, port: int, services: set[str], databases: dict[str, str | None] | None = None,
                     db_hint: bool = False, http: bool = False) -> tuple[str, str | None]:
    """In order: a database port; a service whose service.type is a database; a service that writes logs;
    event.category = database on the call (db_hint); a database word in the name, only for calls without a method or
    path (`http`: `POST /v1/payments` to `pg-api` is a payment gateway, not PostgreSQL); else external."""
    databases = databases or {}
    if port in DB_PORTS:
        return "database", DB_PORTS[port]
    if address in databases:
        return "database", databases[address]
    if address in services:
        return "service", None
    hit, system = (False, None) if http else db_name(address)
    if hit or db_hint:
        return "database", system
    return "external", None


def _strip_prefix(r: dict, prefixes: dict[str, str]) -> dict:
    prefix = prefixes.get(r["service"])
    if int(r.get("observed") or 1) == 2 and prefix and r["path"].startswith(prefix + "/"):
        return {**r, "path": r["path"][len(prefix):]}
    return r


def client_ips(rows: list[dict], prefixes: dict[str, str] | None = None,
               rules: IdRules | None = None) -> dict[str, list[str]]:
    """Source IPs per API key from every row of the API (run.INVENTORY `ips`), the rows left out as duplicates too:
    the gateway's copy of a request carries the user's IP while the service's own copy often has the gateway's.

    A service with gateway rows whose path matches none of its APIs (the gateway prefix was not learned, so
    /api/orders/1 stays apart from /orders/1) gets no IPs at all: its APIs would show only the gateway's internal
    address and be judged internal, while the Mapper's service-level judgment still sees the users' IPs.
    rules: the Inventory's ID positions (learn_id_rules), so the keys are the Inventory's."""
    prefixes = prefixes or {}
    out: dict[str, set[str]] = {}
    gateway_keys: dict[str, set[str]] = {}
    known: set[str] = set()
    owner: dict[str, str] = {}
    for r in rows:
        r = _strip_prefix(r, prefixes)
        key = api_key(r["service"], r["method"], api_template(r["service"], r["method"], r["path"], rules))
        owner[key] = r["service"]
        if int(r.get("observed") or 1) == 2:
            gateway_keys.setdefault(r["service"], set()).add(key)
        if int(r.get("observed") or 1) != 2 or r.get("mode") == "count":
            known.add(key)
        ips = [ip for ip in r.get("ips") or [] if ip]
        if ips:
            out.setdefault(key, set()).update(ips)
    unsure = {service for service, keys in gateway_keys.items() if keys - known}
    return {key: sorted(ips) for key, ips in out.items() if owner[key] not in unsure}


def flow(job_id: str, window: dict, hosts: list[dict], egress: list[dict], spans: list[dict], entries: list[dict],
         proxies: list[dict] = (), service_types: list[dict] = ()) -> dict:
    """hosts: service, hosts[]. egress: src, dst, port, n, db_hint. spans: src, dst, n (parent span → child span).
    entries: svc, ip, has_parent, has_trace, n (requests a service received).
    proxies: src, dst, n (a proxy and the service behind it that logged the same span, run.FRONTS).
    service_types: service, types[] (service.type values; a database's own logs make it a database, not a service)."""
    databases = db_services(list(service_types))
    services = {r["service"] for r in hosts} - set(databases)
    calls = {}

    def add(src, dst, to_type, count, db_system=None, merge=max):
        key = (src, dst, to_type)
        row = calls.setdefault(key, {"from": src, "to": dst, "to_type": to_type, "count": 0})
        if db_system:
            row["db_system"] = db_system
        row["count"] = merge(row["count"], count)

    for r in egress:
        dst, port = split_address(r["dst"], int(r["port"] or 0))
        to_type, system = destination_type(dst, port, services, databases, bool(int(r.get("db_hint") or 0)),
                                           bool(int(r.get("http") or 0)))
        add(r["src"], dst, to_type, int(r["n"]), system, merge=lambda a, b: a + b)
    # Same call seen from both sides keeps the larger count instead of doubling it.
    for r in [*spans, *proxies]:
        if r["dst"] in databases:
            add(r["src"], r["dst"], "database", int(r["n"]), databases[r["dst"]])
        else:
            add(r["src"], r["dst"], "service", int(r["n"]))

    paired = {}
    for r in proxies:
        paired[r["dst"]] = paired.get(r["dst"], 0) + int(r.get("paired_traced") or 0)
    incoming = {}
    for (_, dst, kind), edge in calls.items():
        if kind == "service":
            incoming[dst] = incoming.get(dst, 0) + edge["count"]
    traced_incoming = {}
    untraced = {}
    clients = {}
    for r in entries:
        if r["svc"] in databases:
            continue
        if not r["has_trace"] and r["svc"] in incoming:
            untraced[r["svc"]] = untraced.get(r["svc"], 0) + int(r["n"])
            continue
        if r["has_trace"] and (r["has_parent"] or int(r.get("forwarded") or 0)):
            traced_incoming[r["svc"]] = traced_incoming.get(r["svc"], 0) + int(r["n"])
            continue
        if int(r.get("behind_gateway") or 0):
            continue
        entry = clients.setdefault(r["svc"], {"to": r["svc"], "ips": set(), "count": 0,
                                             "ip_counts": {}, "unattributed_count": 0})
        count = int(r["n"])
        entry["count"] += count
        if r["ip"]:
            entry["ips"].add(r["ip"])
        try:
            address = ipaddress.ip_address(r["ip"])
            if getattr(address, "scope_id", None) is not None:
                raise ValueError("Zone-bearing IPv6 is not an indexable host address")
            ip = str(address)
        except ValueError:
            entry["unattributed_count"] += count
        else:
            entry["ip_counts"][ip] = entry["ip_counts"].get(ip, 0) + count
    # Counts share a window, but individual untraced ingress and egress cannot be paired by IP.
    for svc, received in untraced.items():
        # Proxy pairs and traced recipients can describe the same calls.
        explained = max(traced_incoming.get(svc, 0), paired.get(svc, 0))
        residual = received - max(0, incoming[svc] - explained)
        if residual <= 0:
            continue
        entry = clients.setdefault(svc, {"to": svc, "ips": set(), "count": 0,
                                         "ip_counts": {}, "unattributed_count": 0})
        entry["count"] += residual
        entry["unattributed_count"] += residual
        entry["estimated_count"] = residual
    client_rows = []
    for entry in sorted(clients.values(), key=lambda e: -e["count"]):
        origins = sorted(entry["ip_counts"].items())
        client_rows.append({"to": entry["to"], "ips": sorted(entry["ips"])[:MAX_IPS], "count": entry["count"],
                            "ip_counts": [{"ip": ip, "count": n} for ip, n in origins],
                            "ip_counts_complete": True,
                            "unattributed_count": entry["unattributed_count"],
                            **({"estimated_count": entry["estimated_count"]} if "estimated_count" in entry else {})})

    ordered = [{"from": "clients", "to": c["to"], "to_type": "service", "count": c["count"]} for c in client_rows]
    ordered += sorted(calls.values(), key=lambda c: (-c["count"], c["from"], c["to"]))
    return {
        "sade.job_id": job_id,
        "sade.window": window,
        "sade.services": [{"sade.service": r["service"], "hosts": sorted(h for h in r["hosts"] if h)}
                          for r in sorted(hosts, key=lambda r: r["service"]) if r["service"] not in databases],
        "sade.calls": ordered,
        "sade.clients": client_rows,
    }
