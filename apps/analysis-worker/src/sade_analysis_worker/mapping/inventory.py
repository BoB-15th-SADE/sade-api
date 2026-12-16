"""result_inventory.json (mapping_rules.md chapters 1-8 and 10)."""

from dataclasses import dataclass, field, replace
from collections import Counter
import json
from typing import Any, Callable, Mapping, Sequence

from sade_common import sensitive
from sade_common.fields import Flattened, field_key, flatten_fields, openapi_operations
from sade_common.paths import make_path_key

from .classified import code_fields_classified
from .addresses import AddressBuilder
from .exposure import ExposureJudge
from .fieldmerge import merge_fields, source_fields
from .flow import PASSED_TECHNOLOGIES, address_unknown_db_id, address_unknown_system
from .hosts import REQUEST_HOST
from .model import CountCallsByPath, Json, MappingInputs, MappingRetryableError, SpecUpload
from .names import ServiceNames
from .paths import (code_path_key, LogPathRewriter, case_insensitive_groups, declared_match, join_path, last_param_takes_rest, log_shaped_path, match_rank,
                    server_path, split_candidates)

# Alias suggestions (chapter 2, 11-27): a log-only service and a code or spec service that share this many APIs.
ALIAS_MIN_SHARED = 3
ALIAS_ENOUGH_SHARED = 10
ALIAS_MIN_SHARE = 0.3
ALIAS_COMMON_PATHS = {"health", "healthz", "healthcheck", "ready", "readyz", "readiness", "live", "livez", "liveness",
                      "ping", "status", "metrics", "version", "info", "favicon.ico", "robots.txt"}


def _distinctive(path_key: str) -> bool:
    """A path that says which service it is: a fixed segment, and not only a health or metrics name."""
    fixed = [s for s in path_key.split("/") if s and s != "{}"]
    return bool(fixed) and not (len(fixed) == 1 and fixed[0].lower() in ALIAS_COMMON_PATHS)


def served(status_counts: Mapping[str, int]) -> bool:
    """Whether a log shows the service has the path: a 2xx answer. 404 and 405, 401 and 403 from an auth filter,
    400, a redirect to a login page and 5xx can come back for a path no route has, so without a 2xx a log-only API
    is not Shadow: whether the service has it is unknown."""
    return any(str(status).startswith("2") and count for status, count in status_counts.items())


# The API documentation pages a framework serves on its own (FastAPI, springdoc, springfox): no team writes them as
# an API, so a log-only call to one is not Shadow. Whole paths only, so `/projects/{id}/docs` stays a normal API.
API_DOC_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json", "/swagger.json",
                           "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs", "/v3/api-docs.yaml"})
API_DOC_PREFIXES = ("/swagger-ui/", "/v3/api-docs/", "/swagger-resources")


def api_doc_page(path: str) -> bool:
    return path in API_DOC_PATHS or path.startswith(API_DOC_PREFIXES)


@dataclass
class CodeRef:
    index: int
    api: Json
    full_path: str
    inputs: MappingInputs


@dataclass
class SpecRef:
    upload: SpecUpload
    path: str  # key under `paths`
    operation: Json
    full_path: str  # servers path part (or settings context_path) + path


@dataclass
class LogApi:
    row: Json
    group: str
    method: str
    template: str
    path_key: str


def only_not_found_or_method_not_allowed(calls: int, statuses: Mapping[str, int]) -> bool:
    return calls > 0 and set(statuses) <= {"404", "405"} and sum(statuses.values()) == calls


@dataclass
class Usage:
    calls: int = 0
    status_counts: dict[str, int] = field(default_factory=dict)
    first_seen: str | None = None
    last_seen: str | None = None

    def add(self, calls: int, status_counts: Mapping[str, int], first: str | None, last: str | None) -> None:
        self.calls += calls
        for status, count in status_counts.items():
            self.status_counts[str(status)] = self.status_counts.get(str(status), 0) + int(count)
        if first and (self.first_seen is None or first < self.first_seen):
            self.first_seen = first
        if last and (self.last_seen is None or last > self.last_seen):
            self.last_seen = last


@dataclass
class Entry:
    key: str
    group: str
    method: str
    path_key: str
    code: CodeRef | None = None
    codes: list[CodeRef] = field(default_factory=list)
    spec: SpecRef | None = None
    spec_input_refs: set[str] = field(default_factory=set)
    deployment_template: str | None = None
    log_template: str | None = None
    usage: Usage = field(default_factory=Usage)
    log_labels: set[str] | None = None  # None = no log row carried `sade.sensitive_labels`
    log_query_names: set[str] = field(default_factory=set)
    # log lines whose request carried credentials or did not (log_inventory sade.auth_observed), values never kept
    auth_observed: dict[str, int] = field(default_factory=dict)
    log_body_fields: dict[tuple, str] = field(default_factory=dict)  # (direction, status, field_path) -> type
    client_ips: set[str] | None = None  # None = no log row carried `sade.client_ips`
    log_base_urls: list[Json] = field(default_factory=list)  # `sade.base_urls` items of the attached rows
    log_external_paths: list[str] = field(default_factory=list)  # log paths rewritten into this API (chapter 4)
    # Rows a gateway or BFF recorded and passed to this API (chapter 4, #155), per passing service. They count only
    # when this service has no log calls of its own for the API, and then only the busiest passing service: a request
    # through gateway -> BFF -> owner is in both their logs, so adding them would count it once per hop.
    forwarded: dict[str, Usage] = field(default_factory=dict)
    log_via: dict[tuple[str, str], int] = field(default_factory=dict)  # (passing service, matched_by) -> calls
    priority_logs: list[tuple[Json, bool]] = field(default_factory=list)  # original rows, ambiguous API attribution
    # An API-looking request a gateway answered itself that no code or spec declares (POST /api/graphql): someone
    # tried an API that is not there (chapter 4, 11-27).
    gateway_probe: bool = False

    @property
    def has_log(self) -> bool:
        return self.usage.calls > 0 or self.log_template is not None


@dataclass(frozen=True)
class RowExtras:
    """What a log row carries besides counts. A row's counts can be split by exact path; these
    cannot, so every API that gets calls from the row gets all of them."""

    labels: Any = None  # `sade.sensitive_labels`, None = absent
    ips: set[str] | None = None
    base_urls: tuple = ()
    external_path: str | None = None  # the row's path when a gateway rewrite moved it here
    query_names: tuple[str, ...] = ()
    body_fields: tuple = ()  # `sade.body_fields` items
    priority_rows: tuple = ()
    priority_ambiguous: bool = False
    auth_observed: Any = None  # `sade.auth_observed`, None = absent


def _client_ips(row: Mapping[str, Any]) -> set[str] | None:
    """`sade.client_ips` of a log_inventory row (`{ips, truncated}`), None when the row has none."""
    value = row.get("sade.client_ips")
    if not isinstance(value, Mapping):
        return None
    return set(value.get("ips") or [])


def _merge_log_rows(rows: list[Json]) -> Json:
    """One row for log rows of one service and method that share a path key (`/orders` and `/orders/`)."""
    if len(rows) == 1:
        return rows[0]
    merged, usage = dict(rows[0]), Usage()
    merged["_priority_rows"] = rows
    for row in rows:
        usage.add(row.get("sade.calls") or 0, row.get("sade.status_counts") or {}, row.get("sade.first_seen"), row.get("sade.last_seen"))
    merged.update({"sade.calls": usage.calls, "sade.status_counts": dict(sorted(usage.status_counts.items())),
                   "sade.first_seen": usage.first_seen, "sade.last_seen": usage.last_seen})
    auth: dict[str, int] = {}
    for row in rows:
        for name, count in (row.get("sade.auth_observed") or {}).items():
            auth[name] = auth.get(name, 0) + int(count)
    if auth:
        merged["sade.auth_observed"] = dict(sorted(auth.items()))
    labels = [row["sade.sensitive_labels"] for row in rows if row.get("sade.sensitive_labels") is not None]
    if labels:
        merged["sade.sensitive_labels"] = sorted({label for item in labels for label in item})
    ips = [row["sade.client_ips"] for row in rows if isinstance(row.get("sade.client_ips"), Mapping)]
    if ips:
        merged["sade.client_ips"] = {"ips": sorted({ip for item in ips for ip in item.get("ips") or []}),
                                     "truncated": any(item.get("truncated") for item in ips)}
    base_urls = [item for row in rows for item in row.get("sade.base_urls") or []]
    if base_urls:
        merged["sade.base_urls"] = base_urls
    merged_names = {name for row in rows for name in row.get("sade.query_parameters") or []}
    if merged_names:
        merged["sade.query_parameters"] = sorted(merged_names)
    body_fields = {(f["direction"], f.get("status_code"), tuple(f["field_path"])): f
                   for row in rows for f in row.get("sade.body_fields") or [] if isinstance(f, Mapping)}
    if body_fields:
        merged["sade.body_fields"] = list(body_fields.values())
    return merged


DECIDED = ("declared", "not_declared")


def auth_summary(auth: Mapping[str, str]) -> str:
    """One answer from the code and spec auth values (chapter 7, v1.6). `log` is always unknown."""
    decided = {auth[source] for source in ("code", "spec") if auth[source] in DECIDED}
    if len(decided) == 2:
        return "mismatch"
    if decided == {"declared"}:
        return "required"
    if decided == {"not_declared"}:
        return "none"
    return "unknown"


class InventoryBuilder:
    def __init__(
        self,
        inputs: MappingInputs,
        names: ServiceNames,
        rewriter: LogPathRewriter,
        count_calls: CountCallsByPath | None,
        db_node_id: Callable[[str], str],
        exposure: ExposureJudge,
        addresses: "AddressBuilder",
        external_targets: set[str] | frozenset[str] = frozenset(),
        scoped_names: Mapping[str, Sequence[str]] | None = None,
    ):
        self.inputs = inputs
        # A service name several scanned repositories declare (mapping/scopes.py): their code got scoped names, and a
        # log of that name is matched per API to the one repository whose code has the API (_find).
        self._scoped = {names.group(name): [names.group(item) for item in scoped]
                        for name, scoped in (scoped_names or {}).items()}
        self.gateway_witnesses = {}  # (rule identity, gateway, environment) -> forwarding rule
        self._log_resolved: set[str] = set()   # scoped groups at least one log API was matched to
        # Declared APIs of several such repositories that one log API matched: called, but which one is unknown.
        self._ambiguous_logs: dict[int, list[Entry]] = {}
        self._undetermined: set[str] = set()
        # groups whose code may be missing: a language analysis of their repository failed (set by build())
        self._language_failed: set[str] | None = None
        self.rules = sensitive.effective(inputs.data_types)  # the rules log detection applies (log_detection)
        self.external_targets = external_targets  # groups of outside targets seen only in callers' logs (#154)
        self.exposure = exposure
        self.addresses = addresses
        self.names = names
        self.rewriter = rewriter
        self.count_calls = count_calls
        self.db_node_id = db_node_id
        self.entries: dict[str, Entry] = {}
        self._any_case = case_insensitive_groups(names.group)
        self._folded: dict[tuple[str, str, str], Entry] = {}
        self._tail = last_param_takes_rest()
        self.generated = {}
        self.route_observations = {
            (row["service"], row["method"], row["path"], row["version"], row["environment"]): row
            for row in (inputs.log_inventory or {}).get("sade.route_observations", [])
        }
        # Log analysis kept only the newest route observations: a build missing from them may still be in the logs.
        self.route_observations_truncated = bool((inputs.log_inventory or {}).get("sade.route_observations_truncated"))
        self.capture_identities = Counter(
            (item["service"], capture["deployment_version"], capture["environment"])
            for code in inputs.codes() for item in (code.code_inventory or {}).get("build_evidence", [])
            if item["revision_match"] == "match"
            for capture in [item.get("capture") or {}] if {"deployment_version", "environment"} <= capture.keys()
        )
        for code in inputs.codes():
            for doc in code.generated_specs:
                self.generated.setdefault(names.group((doc.get("info") or {}).get("title", "")), doc)
        self.logs = self._log_apis()
        self.hosts = self._hosts()
        self.called = self._called()
        # Requests a gateway answered itself (log_inventory `sade.gateway_answered`), per gateway group:
        # {"calls", "kinds": {kind: calls}, "declared_calls", "truncated"}
        self.gateway_traffic: dict[str, Json] = {}

    # ---- inputs -------------------------------------------------------------------------------

    def _log_apis(self) -> list[LogApi]:
        logs = []
        for row in (self.inputs.log_inventory or {}).get("sade.apis") or []:
            template = row.get("sade.path_template") or ""
            method = (row.get("http.request.method") or "").upper()
            logs.append(LogApi(row, self.names.group(row["sade.service"]), method, template, make_path_key(template, "observed")))
        logs.sort(key=lambda log: (log.group, log.method, log.path_key, log.template, log.row["sade.service"]))
        # Rows that differ only by a trailing slash share a key: one row, so calls split by exact path are counted once.
        same: dict[tuple[str, str, str], list[LogApi]] = {}
        for log in logs:
            same.setdefault((log.row["sade.service"], log.method, log.path_key), []).append(log)
        merged = [LogApi(_merge_log_rows([log.row for log in group]), group[0].group, group[0].method, group[0].template, group[0].path_key)
                  for group in same.values()]
        return sorted(merged, key=lambda log: (log.group, log.method, log.path_key, log.template, log.row["sade.service"]))

    def _ignore_case(self, group: str) -> bool:
        return self._any_case is None or group in self._any_case

    def _hosts(self) -> dict[str, list[str]]:
        hosts: dict[str, set[str]] = {}
        for service in (self.inputs.log_flow or {}).get("sade.services") or []:
            hosts.setdefault(self.names.group(service["sade.service"]), set()).update(service.get("hosts") or [])
        return {group: sorted(values) for group, values in hosts.items()}

    def _called(self) -> dict[str, set[str]]:
        """Services each service called in logs (log_flow `sade.calls[]` to a service), for same-path forwarding."""
        called: dict[str, set[str]] = {}
        for call in (self.inputs.log_flow or {}).get("sade.calls") or []:
            if call.get("from") in (None, "clients") or call.get("to_type") not in (None, "service") or not call.get("count"):
                continue
            called.setdefault(self.names.group(call["from"]), set()).add(self.names.group(call["to"]))
        return called

    def _log_variants(self, log: LogApi) -> list[tuple[str, Callable[[str], str]]]:
        """(observed key, rewrite) to try: the path as seen, then gateway rewrites."""
        variants = [(log.path_key, lambda path: path)]
        for rewrite in self.rewriter.candidates(log.group, log.method, log.template):
            variants.append((make_path_key(rewrite(log.template), "observed"), rewrite))
        return variants

    # ---- declared APIs ------------------------------------------------------------------------

    def _context_prefixes(self, group: str, openapi_doc: Mapping[str, Any] | None) -> list[str]:
        """Settings `context_paths` first (people win), else path parts of the document's `servers`."""
        for item in self.inputs.settings.get("context_paths") or []:
            if self.names.group(item["service"]) == group:
                return [item["path"].rstrip("/")]
        prefixes = []
        for server in (openapi_doc or {}).get("servers") or []:
            prefix = server_path(server.get("url") or "")
            if prefix not in prefixes:
                prefixes.append(prefix)
        return prefixes or [""]

    def _pick_prefix(self, group: str, prefixes: list[str], operations: list[tuple[str, str]]) -> str:
        """With several servers, the prefix under which most (METHOD, path) are seen in logs; else the first."""
        if len(prefixes) == 1:
            return prefixes[0]
        logs = [(log.method, key) for log in self.logs if log.group == group for key, _ in self._log_variants(log)]
        best, best_score = prefixes[0], 0
        for prefix in prefixes:
            score = 0
            for api_method, path in operations:
                declared = make_path_key(join_path(prefix, path), "declared")
                if any(api_method in (method, "*") and declared_match(key, declared, self._ignore_case(group), self._tail) is not None for method, key in logs):
                    score += 1
            if score > best_score:
                best, best_score = prefix, score
        return best

    def _entry(self, group: str, method: str, path_key: str, identity_path: str | None = None) -> Entry:
        key = f"{self.names.display(group)}:{method}:{identity_path or path_key}"
        if key in self.entries:
            return self.entries[key]
        folded = (group, method, (identity_path or path_key).lower())
        if self._ignore_case(group) and folded in self._folded:
            return self._folded[folded]  # the first spelling (code, then spec, then log) names the API
        self.entries[key] = self._folded[folded] = Entry(key, group, method, path_key)
        return self.entries[key]

    def add_code(self) -> None:
        for code in self.inputs.codes():
            self._add_code(code)

    def _add_code(self, code: MappingInputs) -> None:
        inventory = code.code_inventory or {}
        by_group: dict[str, list[tuple[int, Json]]] = {}
        for index, api in enumerate(inventory.get("apis") or []):
            if api.get("method") is None or api.get("path") is None:
                continue  # stays a scan issue only
            by_group.setdefault(self.names.group(api["service"]["name"]), []).append((index, api))
        for group, apis in sorted(by_group.items()):
            prefixes = self._context_prefixes(group, self.generated.get(group))
            prefix = self._pick_prefix(group, prefixes, [(api["method"].upper(), api["path"]) for _, api in apis])
            ordinary = {(api["method"], make_path_key(api["path"], "declared")) for _, api in apis
                        if "next_route" in api["code"] and not api["code"]["next_route"].get("catch_all")}
            for index, api in apis:
                full_path = join_path(prefix, api["path"])
                path_key = code_path_key(full_path, api)
                catch_all = (api["code"].get("next_route") or {}).get("catch_all")
                identity = None
                if catch_all and (api["method"], make_path_key(api["path"], "declared")) in ordinary:
                    identity = path_key.rpartition("/")[0] + ("/{...}" if catch_all == "required" else "/{...}?")
                entry = self._entry(group, api["method"].upper(), path_key, identity)
                entry.codes.append(CodeRef(index, api, full_path, code))
                # Stable representative for legacy display columns only. All
                # occurrences below contribute fields, labels and completeness.
                entry.codes.sort(key=lambda ref: json.dumps(ref.api, sort_keys=True))
                entry.code = entry.codes[0]

    def add_specs(self) -> None:
        for upload in self.inputs.spec_uploads:
            group = self.names.group(upload.service)
            operations = openapi_operations(upload.document)
            prefixes = self._context_prefixes(group, upload.document)
            prefix = self._pick_prefix(group, prefixes, [(method, path) for path, method, _ in operations])
            for path, method, operation in operations:
                full_path = join_path(prefix, path)
                entry = self._entry(group, method, make_path_key(full_path, "declared"))
                if upload.input_ref:
                    entry.spec_input_refs.add(upload.input_ref)
                if entry.spec is None:
                    entry.spec = SpecRef(upload, path, operation, full_path)

    def add_registered_routes(self) -> None:
        for scope in self.inputs.settings.get("deployment_scopes") or ():
            if not scope.get("deployment_ref"):
                continue
            for route in scope.get("registered_routes") or ():
                path = route["path"]
                entry = self._entry(self.names.group(scope["service"]), route["method"].upper(),
                                    make_path_key(path, "declared"))
                if not entry.deployment_template or path < entry.deployment_template:
                    entry.deployment_template = path

    # ---- logs ---------------------------------------------------------------------------------

    def _candidates(self, group: str, method: str, observed_key: str, fixed_first: bool, counted: bool = False) -> list[Entry]:
        """Declared APIs a log key belongs to. `fixed_first`: only those that match without a `{}` taking a plain
        segment (several are split by exact path). Otherwise the one closest API among those that need it.
        `counted`: the log key has `{}` positions counted from many values (declared_match)."""
        fold = self._ignore_case(group)
        matched, next_matches = [], []
        for entry in self.entries.values():
            if entry.group == group and (entry.code or entry.spec or entry.deployment_template):
                route = next((ref.api["code"]["next_route"] for ref in entry.codes if "next_route" in ref.api["code"]), None)
                catch_all = route.get("catch_all") if route else None
                taken = declared_match(observed_key, entry.path_key, fold, self._tail and route is None,
                                       next_catch_all=catch_all, next_file_route=route is not None, counted=counted)
                if route is not None and taken is not None:
                    # Next resolves the pathname before dispatching the HTTP method.
                    segments = [0 if part != "{}" else 1 for part in entry.path_key.strip("/").split("/")]
                    if catch_all:
                        segments[-1] = 2 if catch_all == "required" else 3
                    next_matches.append((segments, entry, taken, route))
                    continue
                if taken is not None and (not taken) == fixed_first:
                    if entry.method == "*" and route and route.get("method_resolved") is False:
                        continue
                    matched.append((entry, taken, bool(catch_all)))
        if next_matches:
            best = min(rank for rank, *_ in next_matches)
            # A normalized numeric/UUID segment can represent an exact literal route as
            # well as a parameter. Preserve the mapper's exact-path count split there.
            exact_split = any(value == "{}" and pattern != "{}"
                              for _, candidate, _, _ in next_matches
                              for value, pattern in zip(observed_key.split("/"), candidate.path_key.split("/")))
            for rank, entry, taken, route in next_matches:
                if (rank == best or exact_split) and (not taken) == fixed_first and route.get("method_resolved") is not False:
                    matched.append((entry, taken, bool(route.get("catch_all"))))
        for wanted in (method, "*"):
            found = [(e, taken, catch_all) for e, taken, catch_all in matched if e.method == wanted and (wanted == method or e.code)]
            if found and fixed_first:
                return sorted((e for e, _, _ in found), key=lambda e: e.key)
            if found:
                return [min(found, key=lambda item: (item[2], match_rank(item[1]), item[0].key))[0]]
        return []

    def _find(self, log: LogApi) -> tuple[str, list[Entry], Callable[[str], str] | None]:
        """(observed key, declared APIs, rewrite) for a log API: fixed matches of the path as seen and of its
        gateway rewrites first, then matches where a declared `{}` takes a plain value (`/products/iphone-15`)."""
        variants = self._log_variants(log)
        # A position log analysis made {id} by counting values (it lists examples then) can hold declared words.
        counted = bool(log.row.get("sade.id_examples"))
        if scoped := self._scoped.get(log.group):
            # Per API: the repository whose code declares this method and path. When several do (copies of one
            # repository), which one was called cannot be told, so the log stays apart. Checked before the logged
            # name's own APIs, which are then only an uploaded spec that kept the name.
            for fixed_first in (True, False):
                for observed_key, rewrite in variants:
                    found = {group: candidates for group in scoped
                             if (candidates := self._candidates(group, log.method, observed_key, fixed_first, counted))}
                    if len(found) == 1:
                        self._log_resolved.update(found)
                        return observed_key, next(iter(found.values())), rewrite
                    if found:
                        self._ambiguous_logs[id(log)] = [entry for entries in found.values() for entry in entries]
                        return log.path_key, [], None
        for fixed_first in (True, False):
            for observed_key, rewrite in variants:
                candidates = self._candidates(log.group, log.method, observed_key, fixed_first, counted)
                if candidates:
                    return observed_key, candidates, rewrite
        return log.path_key, [], None

    def _forward(self, log: LogApi) -> tuple[Entry, str, Callable[[str], str] | None] | None:
        """The one declared API of another service that a gateway or BFF row was passed to, when nothing in the
        row's own service matched (chapter 4, #155). In order:
        1. a settings `gateway_rules` rule, or a code route of this service, rewrites the path to that service
        2. among the services this one called in logs, exactly one has an API of the same method and path
           (fixed comparison only, not the #110 `{}` that takes a plain value)
        """
        for target, rewrite, kind in self.rewriter.forwards(log.group, log.method, log.template):
            observed_key = make_path_key(rewrite(log.template), "observed")
            for fixed_first in (True, False):
                candidates = self._candidates(target, log.method, observed_key, fixed_first)
                if candidates:
                    if len(candidates) == 1:
                        return candidates[0], kind, rewrite
                    break  # several APIs: not split across services, try the next kind
        hits = []
        for group in sorted(self.called.get(log.group, set()) - {log.group}):
            same = [e for e in self._candidates(group, log.method, log.path_key, True) if e.method == log.method]
            if same:
                hits.append(same)
        if len(hits) == 1 and len(hits[0]) == 1:
            return hits[0][0], "same_path_and_call", None
        return None

    def add_logs(self) -> None:
        for log in self.logs:
            row = log.row
            observed_key, candidates, rewrite = self._find(log)

            base_urls = tuple(item for item in row.get("sade.base_urls") or [] if isinstance(item, Mapping))
            extras = RowExtras(row.get("sade.sensitive_labels"), _client_ips(row), base_urls,
                               query_names=tuple(row.get("sade.query_parameters") or ()),
                               body_fields=tuple(f for f in row.get("sade.body_fields") or [] if isinstance(f, Mapping)),
                               priority_rows=tuple(row.get("_priority_rows") or (row,)),
                               auth_observed=row.get("sade.auth_observed"))
            if rewrite is not None and rewrite(log.template) != log.template:
                extras = replace(extras, external_path=log.template)

            if ambiguous := self._ambiguous_logs.get(id(log)):
                # Declared, so not Shadow; called, so not "not called"; by which repository, unknown. The calls stay
                # on a log-only API of the logged name, which _status keeps out of Shadow.
                self._undetermined.update(entry.key for entry in ambiguous)
                self._attach_log_only(log, row.get("sade.calls") or 0, row.get("sade.status_counts") or {}, row.get("sade.first_seen"), row.get("sade.last_seen"), extras)
                self._undetermined.add(self._entry(log.group, log.method, log.path_key).key)
            elif len(candidates) == 1:
                self._attach(candidates[0], row.get("sade.calls") or 0, row.get("sade.status_counts") or {}, row.get("sade.first_seen"), row.get("sade.last_seen"), extras)
            elif candidates:
                self._split(log, observed_key, candidates, rewrite, extras)
            elif forwarded := self._forward(log):
                self._attach_forwarded(log, *forwarded, extras)
            else:
                self._attach_log_only(log, row.get("sade.calls") or 0, row.get("sade.status_counts") or {}, row.get("sade.first_seen"), row.get("sade.last_seen"), extras)

    def _split(self, log: LogApi, observed_key: str, candidates: list[Entry], rewrite: Callable[[str], str], extras: RowExtras) -> None:
        """Several declared APIs match (`/reports/2024` and `/reports/{year}`).

        Fixed candidates are counted by path, given in the log's own shape (before the gateway rewrite) with
        `{}` where they take any value; every other call of the log API goes to the `{}` candidate, or stays
        log-only.
        """
        if self.count_calls is None:
            raise MappingRetryableError(f"count_calls_by_path is needed for {log.row.get('sade.api_key')}")
        extras = replace(extras, priority_ambiguous=True)
        by_key = {entry.path_key: entry for entry in candidates}
        fixed, general = split_candidates(observed_key, list(by_key))
        exact: dict[str, Entry] = {}
        for key in fixed:
            log_path = log_shaped_path(log.path_key, rewrite, key, self._ignore_case(log.group))
            if log_path is not None:
                exact.setdefault(log_path, by_key[key])
        try:
            counts = self.count_calls(
                # A request host's rows carry the gateway's name; the stored log rows still carry the host's.
                service=log.row.get(REQUEST_HOST) or log.row["sade.service"],
                method=log.row.get("http.request.method") or log.method,
                path_key=log.path_key,
                exact_paths=sorted(exact),
                window=(self.inputs.log_inventory or {}).get("sade.window") or {},
                # Only when set, so a counter without the argument (role 4's contract) keeps working.
                **({"ignore_case": True} if self._ignore_case(log.group) else {}),
            )
        except Exception as error:
            raise MappingRetryableError(f"count_calls_by_path failed for {log.row.get('sade.api_key')}: {error}") from error
        for log_path in sorted(exact):
            self._attach_stats(exact[log_path], (counts.get("exact") or {}).get(log_path), extras)
        other = counts.get("other")
        if general is not None:
            self._attach_stats(by_key[general], other, extras)
        elif other and other.get("calls"):
            self._attach_log_only(log, other.get("calls") or 0, other.get("status_counts") or {}, other.get("first_seen"), other.get("last_seen"), extras)

    def _attach_stats(self, entry: Entry, stats: Mapping[str, Any] | None, extras: RowExtras) -> None:
        if stats and stats.get("calls"):
            self._attach(entry, stats["calls"], stats.get("status_counts") or {}, stats.get("first_seen"), stats.get("last_seen"), extras)

    def _attach_forwarded(self, log: LogApi, entry: Entry, matched_by: str, rewrite: Callable[[str], str] | None,
                          extras: RowExtras) -> None:
        row = log.row
        if rewrite is not None and rewrite(log.template) != log.template:
            extras = replace(extras, external_path=log.template)
        if matched_by == "same_path_and_call":
            extras = replace(extras, priority_ambiguous=True)
        calls = row.get("sade.calls") or 0
        if calls and matched_by in ("settings", "route"):
            rule = self.rewriter.coverage_rule(log.group, log.method, log.template)
            if rule and rule.service == entry.group:
                groups = row.get("sade.environment_usage") or {}
                envs = list(groups)
                if sum(g["calls"] for g in groups.values()) != calls or not envs:
                    envs.append(None)
                for env in envs:
                    self.gateway_witnesses[id(rule), log.group, env] = rule
        self._attach(entry, calls, row.get("sade.status_counts") or {}, row.get("sade.first_seen"), row.get("sade.last_seen"), extras,
                     usage=entry.forwarded.setdefault(log.group, Usage()))
        via = (self.names.display(log.group), matched_by)
        entry.log_via[via] = entry.log_via.get(via, 0) + calls

    def _attach(self, entry: Entry, calls, status_counts, first, last, extras: RowExtras, usage: Usage | None = None) -> None:
        (entry.usage if usage is None else usage).add(calls, status_counts, first, last)
        entry.priority_logs.extend((row, extras.priority_ambiguous) for row in extras.priority_rows)
        if extras.labels is not None:
            entry.log_labels = (entry.log_labels or set()) | set(extras.labels)
        entry.log_query_names.update(extras.query_names)
        if isinstance(extras.auth_observed, Mapping):
            for name, count in extras.auth_observed.items():
                if name in ("credential", "none"):
                    entry.auth_observed[name] = entry.auth_observed.get(name, 0) + int(count)
        for f in extras.body_fields:
            key = (f["direction"], f.get("status_code"), tuple(f["field_path"]))
            kind = f.get("type", "unknown")
            entry.log_body_fields[key] = kind if entry.log_body_fields.get(key, kind) == kind else "unknown"
        if extras.ips is not None:
            entry.client_ips = (entry.client_ips or set()) | extras.ips
        entry.log_base_urls.extend(extras.base_urls)
        if extras.external_path is not None and extras.external_path not in entry.log_external_paths:
            entry.log_external_paths.append(extras.external_path)

    def _attach_log_only(self, log: LogApi, calls, status_counts, first, last, extras: RowExtras) -> None:
        entry = self._entry(log.group, log.method, log.path_key)
        if entry.log_template is None and not (entry.code or entry.spec):
            entry.log_template = log.template
        # a log-only API keeps the log path as its own path, so there is no outside path to add
        self._attach(entry, calls, status_counts, first, last,
                     replace(extras, external_path=None))

    # ---- requests a gateway answered itself (chapter 4, 11-27) -------------------------------------

    def _gateway_target(self, log: LogApi) -> tuple[Entry, Callable[[str], str] | None] | None:
        """The declared API a request the gateway answered itself belongs to: one of the gateway's own service
        (as in add_logs, gateway rewrites included), else a settings or code route, else the one API of the same
        method and path among the services the gateway passed requests to in logs (log_flow), where a declared `{}`
        may take a plain value (/uploads/news/{name} for /uploads/news/a1.webp)."""
        observed_key, candidates, rewrite = self._find(log)
        if candidates:
            if len(candidates) == 1:
                return candidates[0], rewrite
            _, general = split_candidates(observed_key, [entry.path_key for entry in candidates])
            return next((e for e in candidates if e.path_key == general), candidates[0]), rewrite
        for target, rewrite, _ in self.rewriter.forwards(log.group, log.method, log.template):
            observed = make_path_key(rewrite(log.template), "observed")
            for fixed_first in (True, False):
                found = self._candidates(target, log.method, observed, fixed_first)
                if len(found) == 1:
                    return found[0], rewrite
                if found:
                    break
        hits = []
        for group in sorted(self.called.get(log.group, set()) - {log.group}):
            for fixed_first in (True, False):
                found = [e for e in self._candidates(group, log.method, log.path_key, fixed_first) if e.method == log.method]
                if found:
                    hits.append(found)
                    break
        if len(hits) == 1 and len(hits[0]) == 1:
            return hits[0][0], None
        return None

    def add_gateway_answered(self) -> None:
        """A request a gateway answered itself is an API call only when code or spec declares its path; it then
        counts like a row the gateway passed on (`log_via` matched_by `gateway_answered`, used when the API has no
        log calls of its own). An undeclared API-looking one (traffic kind `api`) is a log-only API marked
        `sade.gateway_probe`. Web pages, static files, redirects and probes are counted per gateway only."""
        answered = (self.inputs.log_inventory or {}).get("sade.gateway_answered") or {}
        for total in answered.get("totals") or []:
            group = self.names.group(total["sade.service"])
            traffic = self.gateway_traffic.setdefault(group, {"calls": 0, "kinds": {}, "declared_calls": 0,
                                                               "truncated": bool(answered.get("truncated"))})
            calls = int(total.get("sade.calls") or 0)
            traffic["calls"] += calls
            kind = total.get("sade.traffic_kind") or "page"
            traffic["kinds"][kind] = traffic["kinds"].get(kind, 0) + calls
        for row in answered.get("apis") or []:
            kind = row.get("sade.traffic_kind")
            if kind == "redirect":
                continue  # the request comes again where it was sent
            template = row.get("sade.path_template") or ""
            method = (row.get("http.request.method") or "").upper()
            log = LogApi(row, self.names.group(row["sade.service"]), method, template, make_path_key(template, "observed"))
            calls = int(row.get("sade.calls") or 0)
            extras = RowExtras()  # no priority evidence: these rows are not in log_inventory sade.apis
            target = self._gateway_target(log)
            if target is not None:
                entry, rewrite = target
                if rewrite is not None and rewrite(template) != template:
                    extras = replace(extras, external_path=template)
                self._attach(entry, calls, row.get("sade.status_counts") or {}, row.get("sade.first_seen"),
                             row.get("sade.last_seen"), extras, usage=entry.forwarded.setdefault(log.group, Usage()))
                via = (self.names.display(log.group), "gateway_answered")
                entry.log_via[via] = entry.log_via.get(via, 0) + calls
                traffic = self.gateway_traffic.get(log.group)
                if traffic is not None:
                    traffic["declared_calls"] += calls
            elif kind == "api" or only_not_found_or_method_not_allowed(calls, row.get("sade.status_counts") or {}):
                self._attach_log_only(log, calls, row.get("sade.status_counts") or {}, row.get("sade.first_seen"),
                                      row.get("sade.last_seen"), extras)
                self._entry(log.group, log.method, log.path_key).gateway_probe = True

    def _traffic(self, group: str) -> Json:
        traffic = self.gateway_traffic[group]
        return {**traffic, "kinds": dict(sorted(traffic["kinds"].items()))}

    # ---- alias suggestions (chapter 2, 11-27) ---------------------------------------------------

    def alias_suggestions(self) -> dict[str, list[Json]]:
        """Log-only and spec-only services whose APIs are, method and path key alike (GET and PATCH of one path are two APIs; a
        code `*` method matches no method here), the APIs of a code or spec service under
        another name: {log service: [{service, display, shared_apis, log_apis, examples}]}, most shared first.
        Only a suggestion: names are never merged without `service_aliases` (chapter 2). A pair qualifies with at
        least ALIAS_MIN_SHARED shared APIs, and either ALIAS_ENOUGH_SHARED of them or ALIAS_MIN_SHARE of the log
        service's APIs. Shared means the 11-06 comparison only (log `{}` against declared `{}` or a value-looking
        segment, the rest equal): no declared `{}` taking a plain word. Paths without a fixed segment and health or
        metrics style one-segment paths (ALIAS_COMMON_PATHS) are not counted: every service may have them."""
        declared: dict[str, list[Entry]] = {}
        for entry in self.entries.values():
            if entry.code or entry.spec:
                declared.setdefault(entry.group, []).append(entry)
        logs: dict[str, set[tuple[str, str]]] = {}
        for log in self.logs:
            group = log.group
            if (self.names.has(group, "code") or self.names.has(group, "spec") or group in self.external_targets
                    or not _distinctive(log.path_key)):
                continue
            logs.setdefault(group, set()).add((log.method, log.path_key))
        found: dict[str, list[Json]] = {}
        for group, keys in sorted(logs.items()):
            for other, entries in sorted(declared.items()):
                fold = self._ignore_case(other)
                shared = sorted(
                    (method, key) for method, key in keys
                    if any(e.method == method and declared_match(key, e.path_key, fold, self._tail) == ()
                           for e in entries))
                if len(shared) >= ALIAS_MIN_SHARED and (len(shared) >= ALIAS_ENOUGH_SHARED
                                                        or len(shared) >= ALIAS_MIN_SHARE * len(keys)):
                    found.setdefault(self.names.display(group), []).append({
                        "service": other, "display": self.names.display(other), "shared_apis": len(shared),
                        "log_apis": len(keys), "examples": [f"{method} {key}" for method, key in shared[:3]]})
        # A spec uploaded under another name for the same app (a domain, a team name): only code services are
        # compared, so two specs never suggest each other. A code `*` method matches any method here.
        specs: dict[str, set[tuple[str, str]]] = {}
        code: dict[str, set[tuple[str, str]]] = {}
        for entry in self.entries.values():
            if entry.code:
                code.setdefault(entry.group, set()).add((entry.method, entry.path_key))
            elif entry.spec and not self.names.has(entry.group, "code") and _distinctive(entry.path_key):
                specs.setdefault(entry.group, set()).add((entry.method, entry.path_key))
        for group, keys in sorted(specs.items()):
            for other, declared_keys in sorted(code.items()):
                shared = sorted(k for k in keys if k in declared_keys or ("*", k[1]) in declared_keys)
                if len(shared) >= ALIAS_MIN_SHARED and (len(shared) >= ALIAS_ENOUGH_SHARED
                                                        or len(shared) >= ALIAS_MIN_SHARE * len(keys)):
                    found.setdefault(self.names.display(group), []).append({
                        "service": other, "display": self.names.display(other), "shared_apis": len(shared),
                        "spec_apis": len(keys), "examples": [f"{method} {key}" for method, key in shared[:3]]})
        for items in found.values():
            items.sort(key=lambda item: (-item["shared_apis"], item["service"]))
        return found

    # ---- result -------------------------------------------------------------------------------

    def _partial_indexes(self, code: MappingInputs) -> set[int]:
        scan = (code.code_inventory or {}).get("scan") or {}
        if scan.get("status") != "partial":
            return set()
        found = set()
        for issue in scan.get("issues") or []:
            parts = (issue.get("at") or "").split("/")
            if len(parts) >= 3 and parts[1] == "apis" and parts[2].isdigit():
                found.add(int(parts[2]))
        return found

    def _code_sensitive(self, entry: Entry) -> list[Mapping[str, Any]]:
        return [
            item
            for ref in entry.codes
            for item in ref.inputs.code_sensitive or []
            if self.names.group(item.get("service") or "") == entry.group
            and (item.get("method") or "").upper() == entry.method
            and item.get("path") in (ref.api["path"], ref.full_path)
        ]

    def _spec_sensitive(self, entry: Entry) -> list[Mapping[str, Any]]:
        return [
            item
            for item in entry.spec.upload.sensitive or []
            if (item.get("method") or "").upper() == entry.method and item.get("path") in (entry.spec.path, entry.spec.full_path)
        ]

    def _generated_summary(self, entry: Entry) -> str | None:
        doc = self.generated.get(entry.group)
        if not doc or not entry.code:
            return None
        for path, method, operation in openapi_operations(doc):
            if method == entry.code.api["method"].upper() and operation.get("x-sade-inventory-path", path) == entry.code.api["path"]:
                return operation.get("summary")
        return None

    def _log_only(self, entry: Entry, sources: dict[str, bool]) -> bool:
        """A log-only API of a service a spec or a repository's code declares: Shadow unless undetermined."""
        has_spec = self.names.has(entry.group, "spec")
        # A log-only API of a name several repositories declare is in none of them: still undeclared code.
        has_code = self.names.has(entry.group, "code") or entry.group in self._scoped
        return (not sources["spec"] and (has_code or has_spec) and sources["log"] and not sources["code"]
                and entry.key not in self._undetermined)

    def spec_route_not_found(self, entry: Entry, api: Json) -> bool:
        """Qualify a spec-only route using complete app responses and the final deployment evidence."""
        return bool(entry.spec and not entry.codes and not entry.deployment_template
                    and self.names.has(entry.group, "code") and entry.group not in (self._language_failed or ())
                    and entry.key not in self._undetermined
                    and all(entry.usage is not via for via in entry.forwarded.values())
                    and not any(scope["deployed"] is True for scope in api.get("sade.deployment_evidence", ()))
                    and only_not_found_or_method_not_allowed(entry.usage.calls, entry.usage.status_counts))

    def _status(self, entry: Entry, sources: dict[str, bool]) -> str:
        has_spec = self.names.has(entry.group, "spec")
        if sources["spec"]:
            return "documented"
        if self._log_only(entry, sources) and not self._code_unknown(entry, sources):
            return "shadow" if served(entry.usage.status_counts) and not api_doc_page(entry.path_key) else "unknown"
        if has_spec and sources["code"]:
            return "not_in_spec"
        return "unknown"

    @staticmethod
    def _deprecated(entry: Entry) -> list[Json]:
        """Where the API is marked deprecated: the spec operation's `deprecated: true`, or a code annotation."""
        marks = [{"source": "spec"}] if entry.spec and entry.spec.operation.get("deprecated") is True else []
        for ref in entry.codes:
            mark = (ref.api.get("code") or {}).get("deprecated")
            if mark and {"source": "code", **mark} not in marks:
                marks.append({"source": "code", **mark})
        return marks

    def _auth_evidence(self, entry: Entry) -> Json | None:
        records = [(ref.api.get("code") or {}).get("auth_evidence") for ref in entry.codes]
        if not any(records):
            return None
        present = [record for record in records if record]
        modes = {record["mode"] for record in present}
        evidence = {"mode": modes.pop() if len(modes) == 1 and len(present) == len(records) else "unknown"}
        for key in ("conditions", "declarations", "checks"):
            values = []
            for record in present:
                for item in record[key]:
                    if item not in values:
                        values.append(item)
            evidence[key] = values
        return evidence

    def _auth(self, entry: Entry, evidence: Json | None) -> dict[str, str]:
        code = "unknown"
        if evidence:
            if evidence["mode"] == "required":
                code = "declared"
            # "optional" alone means the credential is read and no rejection was recognized, not that one is absent:
            # only a skipped credential branch shows the request goes on without it (priority.code_anonymous). With
            # several scans of one API, every one must show it (the merged conditions are a union).
            elif evidence["mode"] == "anonymous" or evidence["mode"] == "optional" and all(
                    "credential_branch_skipped" in (((ref.api.get("code") or {}).get("auth_evidence") or {})
                                                    .get("conditions") or ()) for ref in entry.codes):
                code = "not_declared"
        elif entry.code:
            values = [(ref.api.get("code") or {}).get("access") for ref in entry.codes]
            # Location identifies the declaration, not its guard policy. Preserve evaluation order.
            policies = [None if access is None else [(guard["name"], guard.get("arguments")) for guard in access]
                        for access in values]
            if all(policy == policies[0] for policy in policies):
                access = values[0]
                # An empty extraction does not establish absence of a global
                # security policy. Keep raw access unchanged in the code block.
                code = "declared" if access else "unknown"
        spec = "unknown"
        if entry.spec:
            security = entry.spec.operation["security"] if "security" in entry.spec.operation else entry.spec.upload.document.get("security")
            spec = "declared" if security else "not_declared"
        return {"spec": spec, "code": code, "log": "unknown"}

    def _observed_library_mapping(self, library: Json, ref: CodeRef) -> Json:
        captures = library.get("captures") or []
        if not captures or library.get("revision_match") != "match":
            return library
        api = ref.api
        service = api["service"]["name"]
        enriched = []
        for capture in captures:
            version, environment = capture.get("deployment_version"), capture.get("environment")
            context = capture.get("context_path")
            observed_path = join_path(context, api["path"]) if context else ref.full_path
            row = self.route_observations.get((service, api["method"], observed_path, version, environment))
            if row and self.capture_identities[(service, version, environment)] == 1:
                observation = {key: row[key] for key in ("log_entries", "first_seen", "last_seen")}
                capture = {**capture, "observation": observation}
            elif not row and self.route_observations_truncated:
                capture = {**capture, "observation_unavailable": True}
            enriched.append(capture)
        return {**library, "captures": enriched}

    def _code_block(self, entry: Entry) -> Json | None:
        if not entry.code:
            return None
        inventory = entry.code.inputs.code_inventory or {}
        repo = inventory.get("repo") or {}
        api = entry.code.api
        code = api.get("code") or {}
        request_versions = []
        registration_chains = []
        for ref in entry.codes:
            ref_code = ref.api.get("code") or {}
            if sites := ref_code.get("registration_chain"):
                origin = (ref.inputs.code_inventory or {}).get("repo") or {}
                chain = {"repo": origin.get("name"), "commit": origin.get("commit"), "sites": sites}
                if chain not in registration_chains:
                    registration_chains.append(chain)
            for selector in (ref.api.get("code") or {}).get("request_versions", []):
                if selector not in request_versions:
                    request_versions.append(selector)
        return {
            "scan_id": (inventory.get("scan") or {}).get("id"),
            "repo": repo.get("name"),
            "commit": repo.get("commit"),
            "url": repo.get("url"),
            "file": code.get("file"),
            "line": code.get("line"),
            "handler": code.get("handler"),
            **({"next_route": code["next_route"]} if "next_route" in code else {}),
            **({"request_versions": request_versions} if request_versions else {}),
            **({"registration_chains": registration_chains} if registration_chains else {}),
            **{name: code[name] for name in ("owner_candidates", "first_change", "last_change",
                                            "privacy_taint", "build_status", "environments", "deployment_registrations")
               if name in code},
            **({"library": self._observed_library_mapping(code["library"], entry.code)} if code.get("library") else {}),
            "access": code.get("access"),
            "db_access": self._db_access(entry),
        }

    def _db_access(self, entry: Entry) -> list[Json]:
        found = []
        contexts = {id(ref.inputs): ref.inputs for ref in entry.codes}
        for code in contexts.values():
            found.extend(self._db_access_context(entry, code))
        return found

    def _db_access_context(self, entry: Entry, code: MappingInputs) -> list[Json]:
        flow = code.code_flow or {}
        nodes = flow.get("nodes") or {}
        found = []
        for edge in flow.get("edges") or []:
            entry_api = edge.get("entry_api") or {}
            source = nodes.get(edge.get("from")) or {}
            if (
                edge.get("kind") != "database_access"
                or self.names.group(source.get("name") or "") != entry.group
                or not any(entry_api.get("method") == ref.api["method"]
                           and entry_api.get("path") == ref.api["path"] for ref in entry.codes if ref.inputs is code)
            ):
                continue
            database = edge.get("database") or {}
            tables = database.get("tables")
            target = edge.get("to")
            resolved = target is not None and edge.get("resolution") != "unresolved"
            # the database kind without an address: its result_flow node, while the resolution stays unresolved
            unknown = address_unknown_system(edge)
            found.append(
                {
                    "database": self.db_node_id(target, flow) if resolved else
                    address_unknown_db_id(self.names.display(source["name"]), unknown) if unknown else None,
                    **({"conditional_call": True} if edge.get("conditional_call") else {}),
                    **({"after_response": True} if edge.get("after_response") else {}),
                    "system": (nodes.get(target) or {}).get("system") if resolved else unknown,
                    "operation": database.get("operation"),
                    "tables": None if tables is None else [{"name": t["name"], "schema": t.get("schema")} for t in tables],
                    **({"statements": database["statements"]} if database.get("statements") is not None else {}),
                    "entity_type": database.get("entity_type"),
                    "repository_call": database.get("repository_call"),
                    **({key: database[key] for key in ("technology", "execution") if key in database}
                       if database.get("technology") in PASSED_TECHNOLOGIES else {}),
                    "resolution": edge.get("resolution") if resolved else "unresolved",
                    "evidence": [{"file": e.get("file"), "line": e.get("line"), "handler": e.get("handler")} for e in edge.get("evidence") or []],
                }
            )
        return found

    def _sensitive_analysis(self, entry: Entry) -> Json:
        quality = {}
        if entry.code and any(ref.inputs.code_analysis is not None for ref in entry.codes):
            contexts = {id(ref.inputs): ref.inputs for ref in entry.codes}.values()
            qualities = [dict(context.code_analysis or {"status": "unknown"}) for context in contexts]
            priority = ("failed", "running", "pending", "partial", "unknown", "not_analyzed", "completed")
            code = next(q for state in priority for q in qualities if q.get("status") == state).copy()
            # Per API, as priority reads it: a gap elsewhere in the scan does not make this API partial.
            if code.get("status") == "partial" and all(code_fields_classified(ref) for ref in entry.codes):
                code["status"] = "completed"
            code.pop("classified_apis", None)   # read per API above; not repeated on every API
            code.pop("apis_fully_read", None)
            if len(entry.codes) > 1:
                code["declaration_variants"] = True
                if code.get("status") == "completed":
                    code["status"] = "partial"
            quality["code"] = code
        if entry.spec and entry.spec.upload.analysis is not None:
            quality["spec"] = entry.spec.upload.analysis
        return quality

    def _log_body_labels(self, entry: Entry) -> dict[tuple, set[str]]:
        """field_path -> types the logs found by that body key's name, as log detection matched it (rules.names by
        name_key). A type the API's logs did not report is left out, so no field claims more than its logs found.
        A key the masking replaced (`{key}`) has no name to match."""
        found = {}
        for _, _, path in entry.log_body_fields:
            name = next((segment for segment in reversed(path) if segment != "[]"), "{key}")
            if name != "{key}" and (labels := set(self.rules.field_types(name)) & (entry.log_labels or set())):
                found[path] = labels
        return found

    def _api(self, entry: Entry, partial: set[int]) -> Json:
        sources = {"code": entry.code is not None, "spec": entry.spec is not None, "log": entry.has_log}
        code_fields = spec_fields = None
        if entry.code:
            flattened = [flatten_fields(ref.inputs.code_inventory, api=ref.api) for ref in entry.codes]
            rows = {}
            for variant in flattened:
                for row in variant.rows:
                    key = field_key(row)
                    if key not in rows:
                        rows[key] = dict(row)
                    elif rows[key]["type"] != row["type"]:
                        rows[key]["type"] = "unknown"
            code_fields = source_fields(Flattened(list(rows.values()),
                len(entry.codes) == 1 and all(f.comparable for f in flattened)), self._code_sensitive(entry))
        if entry.spec:
            spec_fields = source_fields(flatten_fields(entry.spec.upload.document, path=entry.spec.path, method=entry.method), self._spec_sensitive(entry))
        compare = not any(ref.index in self._partial_indexes(ref.inputs) for ref in entry.codes)
        fields, mismatch = merge_fields(code_fields, spec_fields, compare, entry.log_query_names, entry.log_body_fields,
                                        self._log_body_labels(entry))

        labels = {label for f in fields for label in f["sensitive"]["labels"]} | (entry.log_labels or set())
        if entry.code or entry.spec:
            analyzed = (entry.code and entry.code.inputs.code_sensitive is not None) or (entry.spec and entry.spec.upload.sensitive is not None)
            sensitive_state = "analyzed" if analyzed else "not_analyzed"
        else:
            sensitive_state = "analyzed" if entry.log_labels is not None else "value_unavailable"

        auth_evidence = self._auth_evidence(entry)
        auth = self._auth(entry, auth_evidence)
        quality = self._sensitive_analysis(entry)
        summary = (entry.spec.operation.get("summary") if entry.spec else None) or self._generated_summary(entry)
        if entry.code:
            template = entry.code.full_path
        elif entry.spec:
            template = entry.spec.full_path
        else:
            template = entry.deployment_template or entry.log_template

        if entry.usage.calls > 0:
            reason = "ok"
        elif entry.key in self._undetermined:
            reason = "undetermined"
        elif not self.names.has(entry.group, "log") and entry.group not in self._log_resolved:
            reason = "no_logs_for_service"
        else:
            reason = "not_called"

        return {
            "sade.api_key": entry.key,
            "sade.service": self.names.display(entry.group),
            "http.request.method": entry.method,
            "sade.path_template": template,
            "sade.path_key": entry.path_key,
            "sade.summary": summary,
            "sade.sources": sources,
            "sade.status": self._status(entry, sources),
            "sade.external_target": entry.group in self.external_targets,
            **({"sade.deprecated": marks} if (marks := self._deprecated(entry)) else {}),
            "sade.hosts": self.hosts.get(entry.group, []),
            **self.exposure.judge(
                entry.group,
                entry.method,
                entry.path_key,
                calls=entry.usage.calls,
                client_ips=entry.client_ips,
            ),
            **self.addresses.build(entry, template),
            "sade.access": {"auth": auth, "auth_summary": auth_summary(auth), "scope": None},
            **({"sade.auth_evidence": auth_evidence} if auth_evidence else {}),
            "sade.mismatch": mismatch,
            "sade.sensitive_labels": sorted(labels),
            "sade.sensitive_state": sensitive_state,
            **({"sade.sensitive_analysis": quality} if quality else {}),
            "sade.fields": fields,
            **({"sade.response_evidence": response_evidence} if entry.code and
               (response_evidence := (entry.code.api.get("fields") or {}).get("response_evidence")) else {}),
            "sade.code": self._code_block(entry),
            "sade.usage": {
                "calls": entry.usage.calls,
                "first_seen": entry.usage.first_seen,
                "last_seen": entry.usage.last_seen,
                "status_counts": dict(sorted(entry.usage.status_counts.items())),
                "reason": reason,
                **({"undetermined": "same_name_repositories"} if reason == "undetermined" else
                   {"undetermined": "language_analysis_failed"} if self._code_unknown(entry, sources) else {}),
                **({"auth_observed": dict(sorted(entry.auth_observed.items()))} if entry.auth_observed else {}),
            },
            "sade.log_via": [{"service": service, "calls": calls, "matched_by": matched_by}
                             for (service, matched_by), calls in sorted(entry.log_via.items())],
            **({"sade.gateway_probe": True} if entry.gateway_probe else {}),
            **({"sade.source_log_keys": sorted({row["sade.api_key"] for row, _ in entry.priority_logs
                                               if row.get("sade.api_key") and (row.get("sade.calls") or 0) > 0})}
               if self.inputs.log_inventory is not None else {}),
        }

    def _language_failed_groups(self) -> set[str] | None:
        """The groups whose APIs a failed language analysis (LANGUAGE_ANALYSIS_FAILED) may have left out of the code:
        which services the failed analyzer had is not known, so every service of that repository's code, and (by
        _code_unknown) every service no repository's code declares but a spec does. None: no analysis failed."""
        failed = None
        for code in self.inputs.codes():
            inventory = code.code_inventory or {}
            if any(issue.get("code") == "LANGUAGE_ANALYSIS_FAILED"
                   for issue in (inventory.get("scan") or {}).get("issues") or []):
                failed = failed or set()
                failed.update(self.names.group(api["service"]["name"]) for api in inventory.get("apis") or []
                              if (api.get("service") or {}).get("name"))
        return failed

    def _code_unknown(self, entry: Entry, sources: dict[str, bool]) -> bool:
        """A log-only API that would be Shadow but that the code of a failed language analysis may declare: status
        unknown; its calls are counted as usual, usage.undetermined says why. An API that could not be Shadow anyway
        (in a spec, not served, a documentation page) is not marked (review of #133)."""
        return (self._language_failed is not None and not entry.codes and entry.usage.calls > 0
                and (entry.group in self._language_failed or not self.names.has(entry.group, "code"))
                and self._log_only(entry, sources) and served(entry.usage.status_counts)
                and not api_doc_page(entry.path_key))

    def build(self) -> Json:
        self.add_code()
        self.add_specs()
        self.add_registered_routes()
        self.add_logs()
        self.add_gateway_answered()
        # A registration can attribute log calls on its own; untouched deployment-only candidates
        # are not additional source inventory rows.
        self.entries = {k: e for k, e in self.entries.items()
                        if not e.deployment_template or e.code or e.spec or e.has_log or e.forwarded}
        self._language_failed = self._language_failed_groups()
        for entry in self.entries.values():
            if entry.usage.calls == 0 and entry.forwarded:
                # no own log calls: the busiest passing service stands for the request (ties: name order)
                busiest = min(entry.forwarded.items(), key=lambda item: (-item[1].calls, item[0]))[1]
                if busiest.calls > 0:
                    entry.usage = busiest
        apis = [self._api(self.entries[key], set()) for key in sorted(self.entries)]
        suggestions = self.alias_suggestions()
        services = [
            {"sade.service": name, "sources": self.names.sources(name), "hosts": self.hosts.get(self.names.group(name), []),
             **({"sade.gateway_traffic": self._traffic(self.names.group(name))}
                if self.names.group(name) in self.gateway_traffic else {}),
             **({"sade.alias_suggestions": suggestions[name]} if name in suggestions else {})}
            for name in self.names.all_display()
        ]
        return {"sade.run_id": self.inputs.run_id, "sade.services": services, "sade.apis": apis}
