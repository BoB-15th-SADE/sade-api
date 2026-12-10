"""result_flow.json (mapping_rules.md chapter 9)."""

import base64
import ipaddress
import json
import re

from .exposure import DEFAULT_INTERNAL, code_way_in
from .links import ApiIndex
from .hosts import ENTRY_KEY
from .model import Json, MappingInputs, OriginAddress, OriginAddressSink
from .names import ServiceNames
from .paths import GatewayRoute

CODE_EDGE_KINDS = {"http_call": "http", "route": "route", "database_access": "database"}
OBSERVE_FALLBACK = ("http", "route", "database")  # order for a log call on a code edge of another kind
IP_PREVIEW = 100
ORIGIN_FIELDS = {"ip_counts", "ip_counts_complete", "unattributed_count"}
# code_flow `database.technology` values that name the database kind itself (jpa or mybatis do not).
ADDRESS_UNKNOWN_SYSTEMS = {"mongodb": "MongoDB", "redis": "Redis"}
# database technologies of the FastAPI / Rust adapters: their technology and execution reach the API rows
PASSED_TECHNOLOGIES = {"sqlalchemy", "sqlmodel", "psycopg", "asyncpg", "redis"}
# HTTP clients of the FastAPI / Rust adapters: a call of theirs without a basis names an address, not a service
NEW_HTTP_LIBRARIES = {"httpx", "requests", "aiohttp", "urllib", "reqwest"}
EDGE_ISSUE_AT = re.compile(r"/edges/(\d+)(?:/|$)")


def new_language(edge: Json) -> bool:
    """A code_flow edge of the FastAPI / Rust adapters: only these carry call sites and issues to result_flow, so
    the Spring, Node.js and PHP results stay as they were."""
    return ((edge.get("http_call") or {}).get("library") in NEW_HTTP_LIBRARIES
            or (edge.get("database") or {}).get("technology") in PASSED_TECHNOLOGIES)


def _site(edge: Json) -> Json:
    """Where the call is made and what it does. A Redis key is never kept: only the command."""
    place = next(iter(edge.get("evidence") or []), {})
    site = {"file": place.get("file"), "line": place.get("line"), "resolution": edge.get("resolution"), **({"after_response": True} if edge.get("after_response") else {})}
    if edge.get("kind") == "http_call":
        call = edge.get("http_call") or {}
        if edge.get("conditional_call"):
            site["conditional_call"] = True
        # One HTTP call can cite both the dispatch expression and the code that
        # constructed its request. Keep them together on the same call site.
        related = list(dict.fromkeys((item.get("file"), item.get("line"))
                                     for item in (edge.get("evidence") or [])[1:]
                                     if (item.get("file"), item.get("line")) != (site["file"], site["line"])))
        if related:
            site["related_locations"] = [{"file": file, "line": line} for file, line in related]
        return {**site, "method": call.get("method"), "path": call.get("path")}
    database = edge.get("database") or {}
    site |= {"technology": database.get("technology"), "operation": database.get("operation")}
    if database.get("technology") == "redis":
        # a Redis command is what the screen shows in place of a table; an SQL driver method is not a command
        site["command"] = (database.get("execution") or {}).get("method_name")
    return site


DEFAULT_DB_PORTS = {"mongodb": 27017, "mysql": 3306, "mariadb": 3306, "postgresql": 5432, "redis": 6379,
                    "sqlserver": 1433, "cockroachdb": 26257}


def address_unknown_system(edge: Json) -> str | None:
    """The database kind of a destination-less database access, when its technology names one.

    An app that reads its database address from the environment (`mongoose.connect(process.env.MONGODB_URI)`) has
    no host or name to make a code_flow node from, but the code still says which kind of database it talks to."""
    if edge.get("kind") != "database_access" or (edge.get("to") is not None and edge.get("resolution") != "unresolved"):
        return None
    technology = (edge.get("database") or {}).get("technology")
    return technology if technology in ADDRESS_UNKNOWN_SYSTEMS else None


def address_unknown_db_id(service: str, system: str) -> str:
    """One node per calling service and database kind: two services reading the same variable may still differ."""
    return f"db:unresolved/{service}/{system}"


class FlowBuilder:
    def __init__(self, inputs: MappingInputs, names: ServiceNames, *, origin_address_sink: OriginAddressSink | None = None):
        self.inputs = inputs
        # {request host: {writer service: calls it logged}} (hosts.with_entry_hosts)
        self.entry_hosts: dict[str, dict[str, int]] = (inputs.log_flow or {}).get(ENTRY_KEY) or {}
        self.origin_address_sink = origin_address_sink
        self.legacy_reconciled = True
        self.names = names
        self.code_flow = inputs.code_flow or {}
        self.code_nodes = self.code_flow.get("nodes") or {}
        self.scan_id = (self.code_flow.get("scan") or {}).get("id")
        self.address_services = {a["address"]: a["service"] for a in inputs.settings.get("address_services") or []}
        self.nodes: dict[str, Json] = {}
        self.edges: dict[tuple, Json] = {}
        self.code_edges: dict[tuple, list[Json]] = {}  # code_flow edges behind each result edge
        self.logical_receivers: dict[tuple[str, str], list[Json]] = {}
        # FastAPI / Rust edges only: call sites and the scan issues pointing at them, per result edge
        self.edge_sites: dict[tuple, dict[str, Json]] = {}
        self.edge_issues: dict[tuple, dict[tuple, Json]] = {}
        self.unresolved: dict[tuple, int] = {}
        self.unresolved_db_details: dict[str, dict[tuple, Json]] = {}
        self.unresolved_http_details: dict[str, dict[tuple, Json]] = {}
        self._outside_apis: dict[str, list[Json]] = {}  # outside target label -> its Inventory APIs (#154)

    # ---- node ids -----------------------------------------------------------------------------

    def db_node_id(self, node_id: str, flow=None) -> str:
        flow = self.code_flow if flow is None else flow
        node = (flow.get("nodes") or {}).get(node_id) or {}
        port = node.get("port")
        if port is None and node.get("host") is not None:
            # A connection without a port goes to the driver's default one: mongodb://localhost/test and
            # localhost:27017/test are one database.
            port = DEFAULT_DB_PORTS.get(node.get("system"))
        values = [node.get("system"), node.get("host"), port, node.get("name")]
        if all(v is not None for v in values):
            system, host, port, name = values
            return f"db:{system}/{host}:{port}/{name}"
        return f"db:{(flow.get('scan') or {}).get('id')}/{node_id}"

    def _call_target(self, name: str) -> str:
        """Where a call to `name` lands: a request host node in front of its writers, else the service."""
        if name in self.entry_hosts:
            return self._other(f"host:{name}", "host", name, "log")
        return self._service(name)

    def _service(self, name: str) -> str:
        display = self.names.display(name)
        node_id = f"svc:{display}"
        if node_id not in self.nodes:
            self.nodes[node_id] = {"type": "service", "label": display, "group": self.names.group(name), "hosts": set(), "ips": set(), "system": None, "sources": set()}
        return node_id

    def _other(self, node_id: str, node_type: str, label: str, source: str, system: str | None = None) -> str:
        node = self.nodes.setdefault(node_id, {"type": node_type, "label": label, "hosts": set(), "ips": set(), "system": system, "sources": set()})
        node["sources"].add(source)
        if node["system"] is None:
            node["system"] = system
        return node_id

    def _code_node(self, node_id: str, *, by_name: bool = True, transport: bool = False) -> str | None:
        node = self.code_nodes.get(node_id)
        if not node:
            return None
        kind = node.get("kind")
        if kind == "service":
            return self._service(node["name"])
        if kind == "database":
            return self._other(self.db_node_id(node_id), "database", node.get("name") or node.get("host") or node_id, "code", node.get("system"))
        if kind == "http_endpoint":
            host = node.get("host") or ""
            address = f"{host}:{node['port']}" if node.get("port") else host
            service = self.address_services.get(address) or self.address_services.get(host)
            if service:
                return self._service(service)
            if transport:
                scheme = node.get("scheme")
                port = node.get("port")
                if port is None:
                    port = {"http": 80, "https": 443}.get(scheme)
                address = f"[{host}]" if ":" in host else host
                address += f":{port}" if port is not None else ""
                address = f"{scheme}://{address}" if scheme else address
                return self._other(f"ext:{address}", "external", address, "code")
            if by_name and self.names.known(host):
                return self._service(host)
            return self._other(f"ext:{address}", "external", address, "code")
        return None

    # ---- edges --------------------------------------------------------------------------------

    @staticmethod
    def _proxy_transport(edge: Json) -> bool:
        return ((edge.get('http_call') or {}).get('forwarding') is not None
                or (edge.get('route') or {}).get('service_target') is not None)

    def _add_code_edges(self) -> list[tuple[str, str, str]]:
        found = []
        for code in self.inputs.codes():
            self.code_flow = code.code_flow or {}
            self.code_nodes = self.code_flow.get("nodes") or {}
            found.extend(self._add_code_context())
        return found

    def _add_code_context(self) -> list[tuple[str, str, str]]:
        """Returns (service group, db node id, system) for every resolved database access, for log DB matching."""
        transport_nodes = {e.get('to') for e in self.code_flow.get('edges') or [] if self._proxy_transport(e)}
        ordinary_nodes = {e.get('to') for e in self.code_flow.get('edges') or [] if not self._proxy_transport(e)}
        for node_id in sorted(self.code_nodes):
            self._code_node(node_id, transport=node_id in transport_nodes - ordinary_nodes)
        db_access = []
        issues_at: dict[int, list[Json]] = {}
        for issue in (self.code_flow.get("scan") or {}).get("issues") or []:
            found = EDGE_ISSUE_AT.match(issue.get("at") or "")
            if found:
                issues_at.setdefault(int(found[1]), []).append({"code": issue["code"], "detail": issue.get("detail")})
        for position, edge in enumerate(self.code_flow.get("edges") or []):
            kind = CODE_EDGE_KINDS.get(edge.get("kind"))
            source_node = self.code_nodes.get(edge.get("from")) or {}
            if kind is None or source_node.get("kind") != "service":
                continue
            source = self._service(source_node["name"])
            forwarding = (edge.get('http_call') or {}).get('forwarding') or {}
            if (kind == 'http' and forwarding.get('resolution') == 'resolved'
                    and not forwarding.get('conditions') and forwarding.get('receiver')
                    and any(n.get('kind') == 'service' and n.get('name') == forwarding.get('service')
                            for n in self.code_nodes.values())):
                target = self._service(forwarding['service'])
                self.logical_receivers.setdefault((source, target), []).append(edge)
            system = address_unknown_system(edge)
            if system is not None:
                # Drawn to a node of its database kind, kept apart from any resolved database: not a guessed address.
                target = self._other(address_unknown_db_id(self.nodes[source]["label"], system), "database",
                                     ADDRESS_UNKNOWN_SYSTEMS[system], "code", system)
                self.nodes[target]["address_unresolved"] = True
            elif edge.get("resolution") == "unresolved" or edge.get("to") is None:
                self.unresolved[(source, kind)] = self.unresolved.get((source, kind), 0) + 1
                if kind == "database":
                    self._record_unresolved_db(source, edge)
                elif kind == "http" and (edge.get("entry_api") or new_language(edge)):
                    # a FastAPI / Rust call outside any API (a Rust client, a startup call) keeps its file and line
                    self._record_unresolved_http(source, edge)
                continue
            else:
                target = self._code_node(edge["to"], by_name="basis" in edge or not new_language(edge),
                                         transport=self._proxy_transport(edge))
            if target is None:
                continue
            line = self.edges.setdefault((source, target, kind), {"code": None, "observed": False, "count": 0})
            if line["code"] != "resolved":
                line["code"] = "candidate" if system is not None else edge.get("resolution")
            self.code_edges.setdefault((source, target, kind), []).append(edge)
            if new_language(edge):
                site = _site(edge)
                key = (site["file"] or "", site["line"] or 0, json.dumps(site, sort_keys=True))
                self.edge_sites.setdefault((source, target, kind), {})[key] = site
                for issue in issues_at.get(position, []):
                    self.edge_issues.setdefault((source, target, kind), {})[(issue["code"], issue["detail"])] = issue
            if kind == "database" and system is None:
                db = self.code_nodes[edge["to"]]
                db_access.append((self.names.group(source_node["name"]), target, db))
        return db_access

    def _record_unresolved_db(self, source: str, edge: Json) -> None:
        entry = edge.get("entry_api") or {}
        database = edge.get("database") or {}
        location = next(iter(edge.get("evidence") or []), {})
        tables = sorted({table["name"] for table in database.get("tables") or [] if table.get("name")})
        scan_id = (self.code_flow.get("scan") or {}).get("id")
        origin = edge.get("entry_origin") or {}
        origin_source = origin.get("source") or {}
        conditional = edge.get("conditional_call")
        key = (scan_id, entry.get("method"), entry.get("path"), database.get("operation"),
               tuple(tables), location.get("file"), location.get("line"), origin.get("kind"),
               origin_source.get("file"), origin_source.get("line"), conditional, edge.get("after_response"))
        records = self.unresolved_db_details.setdefault(source, {})
        if key not in records:
            records[key] = {
                "scan_id": scan_id, "method": entry.get("method"), "path": entry.get("path"),
                "operation": database.get("operation"), "tables": tables, "file": location.get("file"),
                "line": location.get("line"), "reason": "database_destination_unresolved", "count": 0,
            }
            if origin:
                records[key]["entry_origin"] = origin
            if conditional is not None:
                records[key]["conditional_call"] = conditional
            if edge.get("after_response"):
                records[key]["after_response"] = True
        records[key]["count"] += 1

    def _record_unresolved_http(self, source: str, edge: Json) -> None:
        entry, call = edge.get("entry_api") or {}, edge.get("http_call") or {}
        site = _site(edge)
        record = {
            "scan_id": (self.code_flow.get("scan") or {}).get("id"),
            "method": entry.get("method"), "path": entry.get("path"),
            "library": call.get("library"), "http_method": call.get("method"), "http_path": call.get("path"),
            "file": site.get("file"), "line": site.get("line"),
            "conditional_call": bool(edge.get("conditional_call")), **({"after_response": True} if edge.get("after_response") else {}),
        }
        related = site.get("related_locations", [])
        key = (*record.values(), tuple((loc["file"], loc["line"]) for loc in related))
        if related:
            record["related_locations"] = related
        records = self.unresolved_http_details.setdefault(source, {})
        records.setdefault(key, {**record, "count": 0})["count"] += 1

    def _unresolved_rows(self, index: ApiIndex) -> list[Json]:
        rows = []
        for (source, kind), count in sorted(self.unresolved.items()):
            row = {"from": source, "kind": kind, "count": count}
            if kind == "database" and source in self.unresolved_db_details:
                group = self.nodes[source]["group"]
                row["evidence"] = [
                    {**record, "api_key": index.find(group, record)}
                    for record in self.unresolved_db_details[source].values()
                ]
            if kind == "http" and source in self.unresolved_http_details:
                group = self.nodes[source]["group"]
                row["http_evidence"] = [{**record, "api_key": index.find(group, record)}
                                        for record in self.unresolved_http_details[source].values()]
            rows.append(row)
        return rows

    def _log_db(self, caller: str, target: str, system: str | None, db_access, log_dbs: dict[tuple[str, str], set[str]]) -> str:
        """The DB node of a log database call (chapter 9). First the address or name rule; else (#153) one code DB and
        one log address of the same kind for the caller are the same DB. `log_dbs`: the caller's log DB addresses by
        (service group, kind), counted before any is matched."""
        group = self.names.group(caller)
        same_kind = {node_id for g, node_id, db in db_access
                     if g == group and (db.get("system") or "").lower() == (system or "").lower()}
        matches = {node_id for g, node_id, db in db_access
                   if node_id in same_kind and g == group and target in (db.get("host"), db.get("name"))}
        if len(matches) == 1:
            node_id = next(iter(matches))
            self.nodes[node_id]["sources"].add("log")
            return node_id
        if system and len(same_kind) == 1 and log_dbs.get((group, system.lower())) == {target}:
            node_id = next(iter(same_kind))
            self.nodes[node_id]["sources"].add("log")
            self.nodes[node_id]["hosts"].add(target)  # the address the logs use (`customer-postgresql`)
            return node_id
        return self._other(f"db:log/{self.names.display(caller)}/{system}/{target}", "database", target, "log", system)

    def _origin(self, scope, *, ips=(), partner=None, cidrs=(), complete=True, reasons=(), unknown_total=False,
                unattributed_count=0):
        """Merge only an origin's metadata; calls remain on each exact target's edge."""
        suffix = "clients" if scope == "legacy" else scope
        if scope == "partner":
            suffix += ":" + base64.urlsafe_b64encode(partner.encode("utf-8")).decode("ascii").rstrip("=")
        label = "clients" if scope == "legacy" else partner if partner is not None else scope
        node_id = self._other(f"client:{suffix}", "clients", label, "log")
        node = self.nodes[node_id]
        node["ips"].update(ips)
        origin = node.setdefault("client_origin", {
            "scope": scope, "partner_name": partner, "partner_cidrs": set(),
            "settings_version": self.inputs.settings_version, "complete": True, "reasons": set(),
        })
        origin["partner_cidrs"].update(cidrs)
        origin["complete"] &= complete
        origin["reasons"].update(reasons)
        node["unknown_ip_total"] = node.get("unknown_ip_total", False) or unknown_total
        node["unattributed_count"] = node.get("unattributed_count", 0) + unattributed_count
        return node_id

    def _origin_networks(self):
        """Reject invalid attribution settings rather than silently classifying them as Public."""
        version = self.inputs.settings_version
        if version is None:
            return None
        if type(version) is not int or version < 1:
            raise ValueError("Client origins require a positive settings snapshot version")
        settings = self.inputs.settings
        internal = settings.get("internal_networks", [])
        partners = settings.get("partner_ips", [])
        if not isinstance(internal, list) or not isinstance(partners, list):
            raise ValueError("Invalid client origin settings")
        try:
            if any(not isinstance(cidr, str) for cidr in internal):
                raise ValueError("Invalid internal networks")
            internal_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in internal or DEFAULT_INTERNAL]
            partner_networks = []
            for item in partners:
                name, cidr = item["name"], item["cidr"]
                if not isinstance(name, str) or not name or name != name.strip() or not isinstance(cidr, str):
                    raise ValueError("Invalid partner settings")
                partner_networks.append((name, cidr, ipaddress.ip_network(cidr, strict=False)))
        except (ValueError, TypeError, KeyError) as error:
            raise ValueError("Invalid client origin settings") from error
        return internal_networks, partner_networks

    @staticmethod
    def _client_extension(client):
        """Validate the atomic extension before any aggregate root call is replaced."""
        def count(value, *, positive=False):
            if type(value) is not int or value < (1 if positive else 0):
                raise ValueError("Invalid client origin count")
            return value

        if not ORIGIN_FIELDS <= client.keys():
            raise ValueError("Incomplete client origin extension")
        total = count(client.get("count"))
        complete = client["ip_counts_complete"]
        remainder = count(client["unattributed_count"])
        rows = client["ip_counts"]
        if type(complete) is not bool or not isinstance(rows, list):
            raise ValueError("Invalid client origin IP counts")
        if not complete and remainder == 0:
            raise ValueError("Incomplete client origins require an unattributed remainder")
        ips = {}
        for row in rows:
            if (not isinstance(row, dict) or set(row) != {"ip", "count"}
                    or not isinstance(row["ip"], str) or "%" in row["ip"]):
                raise ValueError("Invalid client origin IP entry")
            try:
                canonical = str(ipaddress.ip_address(row["ip"]))
            except ValueError as error:
                raise ValueError("Invalid client origin IP") from error
            if canonical != row["ip"] or canonical in ips:
                raise ValueError("Client origin IPs must be unique and canonical")
            ips[canonical] = count(row["count"], positive=True)
        if sum(ips.values()) + remainder != total:
            raise ValueError("Client origin counts disagree with the root total")
        estimated = count(client.get("estimated_count", 0))
        if estimated > remainder:
            raise ValueError("Estimated client count exceeds the unattributed remainder")
        return ips, complete, remainder, estimated

    def _add_client_origins(self, clients, calls):
        extended = {}
        legacy_counts = {}
        for client in clients:
            if ORIGIN_FIELDS & client.keys():
                target = client.get("to")
                if not isinstance(target, str) or not target:
                    raise ValueError("Client origins require a target service")
                if sum(c.get("to") == target for c in clients) != 1:
                    raise ValueError("Duplicate client origin target")
                ips, complete, remainder, estimated = self._client_extension(client)
                root_calls = [c for c in calls if c.get("from") == "clients" and c.get("to") == target
                              and c.get("to_type") == "service"]
                if (len(root_calls) != 1 or type(root_calls[0].get("count")) is not int
                        or root_calls[0]["count"] != client["count"]):
                    raise ValueError("Client origins need one matching root call")
                extended[target] = (ips, complete, remainder, estimated)
            else:
                self._origin("legacy", ips=[ip for ip in client.get("ips") or [] if isinstance(ip, str)],
                             complete=False, reasons=["legacy_input"], unknown_total=True)
                target, n = client.get("to"), client.get("count")
                if not isinstance(target, str) or not target or type(n) is not int or n < 0:
                    self.legacy_reconciled = False
                else:
                    group = self.names.group(target)
                    legacy_counts[group] = legacy_counts.get(group, 0) + n

        for group, total in legacy_counts.items():
            root = [c.get("count") for c in calls if c.get("from") == "clients"
                    and c.get("to_type") not in {"external", "database"}
                    and self.names.group(c.get("to")) == group]
            if any(type(n) is not int or n < 0 for n in root) or sum(root) != total:
                self.legacy_reconciled = False

        networks = self._origin_networks() if extended else None
        for target, (ips, complete, remainder, estimated) in sorted(extended.items()):
            reasons = [] if complete else ["incomplete_ip_counts"]
            remainder_reasons = list(reasons)
            if estimated:
                remainder_reasons.append("untraced_ingress_estimate")
            if complete and remainder > estimated:
                remainder_reasons.append("missing_or_invalid_ip")
            target_node = self._call_target(target)
            if networks is None:
                source = self._origin("unknown", ips=ips, complete=complete,
                    reasons=[*remainder_reasons, "settings_unavailable"] if estimated else [*reasons, "settings_unavailable"], unknown_total=not complete,
                    unattributed_count=remainder)
                if self.origin_address_sink is not None:
                    for ip, n in sorted(ips.items()):
                        self.origin_address_sink(OriginAddress(source, ip, n))
                self._observe(source, target_node, "http", sum(ips.values()) + remainder)
                continue
            internal, partners = networks
            for ip, n in sorted(ips.items()):
                address = ipaddress.ip_address(ip)
                matches = {}
                for name, cidr, network in partners:
                    if address.version == network.version and address in network:
                        matches.setdefault(name, set()).add(cidr)
                if len(matches) > 1:
                    source = self._origin("unknown", ips=[ip], complete=complete,
                        reasons=[*reasons, "ambiguous_partner"])
                elif matches:
                    name, cidrs = next(iter(matches.items()))
                    source = self._origin("partner", ips=[ip], partner=name, cidrs=cidrs,
                                          complete=complete, reasons=reasons)
                else:
                    scope = "internal" if any(address.version == net.version and address in net for net in internal) else "public"
                    source = self._origin(scope, ips=[ip], complete=complete, reasons=reasons)
                self._observe(source, target_node, "http", n)
                if self.origin_address_sink is not None:
                    self.origin_address_sink(OriginAddress(source, ip, n))
            if remainder or not ips:
                source = self._origin("unknown", complete=complete, reasons=remainder_reasons,
                                      unknown_total=not complete, unattributed_count=remainder)
                self._observe(source, target_node, "http", remainder)
        return extended

    def _ip_snapshot(self, node_id, node):
        origin = node["client_origin"]
        if origin["scope"] == "legacy":
            return {"status": "legacy", "total": None, "unattributed_count": (sum(
                line["count"] for (source, _, _), line in self.edges.items() if source == node_id)
                if self.legacy_reconciled else None),
                "reanalysis_required": True}
        if self.origin_address_sink is None:
            return {"status": "not_available", "total": None, "unattributed_count": None,
                    "reanalysis_required": None}
        return {"status": "complete" if origin["complete"] else "capped", "total": len(node["ips"]),
                "unattributed_count": node["unattributed_count"], "reanalysis_required": not origin["complete"]}

    def _add_log_edges(self, db_access) -> None:
        log_flow = self.inputs.log_flow or {}
        for service in log_flow.get("sade.services") or []:
            self.nodes[self._service(service["sade.service"])]["hosts"].update(service.get("hosts") or [])
        calls = sorted(log_flow.get("sade.calls") or [], key=lambda c: (c.get("from") or "", c.get("to") or "", c.get("to_type") or "", c.get("db_system") or ""))
        extended = self._add_client_origins(log_flow.get("sade.clients") or [], calls)
        log_dbs: dict[tuple[str, str], set[str]] = {}
        for call in calls:
            if call.get("to_type") == "database" and call.get("db_system") and call["from"] != "clients":
                log_dbs.setdefault((self.names.group(call["from"]), call["db_system"].lower()), set()).add(call["to"])
        for call in calls:
            if call["from"] == "clients" and len(self.entry_hosts.get(call["to"], ())) == 1:
                # the host received the requests and its writer (the gateway) handled them
                self._observe(self._call_target(call["to"]), self._service(next(iter(self.entry_hosts[call["to"]]))),
                              "http", int(call.get("count") or 0))
            if call["from"] == "clients" and call.get("to_type") == "service" and call["to"] in extended:
                continue  # already reconciled and replaced by exact origin counts
            source = (self._origin("legacy", complete=False, reasons=["legacy_input"], unknown_total=True)
                      if call["from"] == "clients" else self._service(call["from"]))
            to_type = call.get("to_type")
            if to_type == "database":
                target, kind = self._log_db(call["from"], call["to"], call.get("db_system"), db_access, log_dbs), "database"
            elif to_type == "external" and call["to"] in self.address_services:
                # people named this address a service (#154): e.g. an internal service whose logs are not collected
                target, kind = self._service(self.address_services[call["to"]]), "http"
            elif to_type == "external":
                target, kind = self._other(f"ext:{call['to']}", "external", call["to"], "log"), "http"
            elif call["from"] == "clients":
                target, kind = self._call_target(call["to"]), "http"
            else:
                target, kind = self._call_target(call["to"]), "http"
            self._observe(source, target, kind, int(call.get("count") or 0))
        for name, writers in self.entry_hosts.items():
            if len(writers) > 1:
                # one host in front of several services: each line counts the requests that service logged for it
                for writer, count in sorted(writers.items()):
                    self._observe(self._call_target(name), self._service(writer), "http", count)

    def _observe(self, source: str, target: str, kind: str, count: int) -> None:
        """A log call goes to ONE edge between the two nodes: the code edge of the same kind, else a code
        edge of another kind (http > route > database), else a log-only edge."""
        code_kinds = {k[2] for k in self.edges if k[0] == source and k[1] == target and self.edges[k]["code"] is not None}
        if kind not in code_kinds:
            kind = next((k for k in OBSERVE_FALLBACK if k in code_kinds), kind)
        line = self.edges.setdefault((source, target, kind), {"code": None, "observed": False, "count": 0})
        line["observed"] = True
        line["count"] += count

    # ---- APIs on edges (chapter 9, 11-06 v1.2) ------------------------------------------------

    @staticmethod
    def _api_item(index: ApiIndex, from_api: str | None, to_api: str | None, external: bool) -> Json:
        if external:
            # no field definitions on the far side: what the calling API received may go out
            return {"from_api": from_api, "to_api": None, "request_labels": sorted(index.labels(from_api, "request")), "response_labels": [], "estimated": True}
        return {
            "from_api": from_api,
            "to_api": to_api,
            "request_labels": sorted(index.labels(to_api, "request")),
            "response_labels": sorted(index.labels(to_api, "response")),
            "estimated": False,
        }

    def _edge_apis(self, index: ApiIndex, source: str, target: str, kind: str) -> list[Json]:
        source_group = self.nodes[source].get("group")
        target_node = self.nodes[target]
        items = []
        package_sites = {}
        for edge in self.code_edges.get((source, target, kind), []):
            if kind == "route":
                if target_node["type"] != "service":
                    continue
                route = GatewayRoute(source_group, target_node["group"], edge)
                for key, method, path_key in index.keys_of(target_node["group"]):
                    if route.reaches(method, path_key) is True:
                        items.append(self._api_item(index, None, key, False))
            elif kind == "http":
                from_api = index.find(source_group, edge.get("entry_api"))
                to_api = None
                if target_node["type"] == "service":
                    # Prefer the explicit Inventory reference; the call-site path
                    # is a fallback. Equal values are valid and do not add an edge.
                    to_api = index.find(target_node["group"], edge.get("target_api") or edge.get("http_call"))
                if from_api is None and to_api is None:
                    continue
                items.append(self._api_item(index, from_api, to_api, target_node["type"] == "external"))
                if edge.get("package_implementation") and from_api:
                    sites = package_sites.setdefault((from_api, to_api or ""), set())
                    sites.update((s["file"], s["line"]) for s in edge["evidence"])
        if kind == "http" and target_node["type"] == "external":
            # APIs of an outside target, seen in callers' outbound logs (#154). Rows do not say which caller sent
            # them, so every caller's edge lists all of them. Log labels have no direction: given as request labels.
            for api in self._outside_apis.get(target_node["label"], []):
                items.append({"from_api": None, "to_api": api["sade.api_key"], "request_labels": list(api["sade.sensitive_labels"]),
                              "response_labels": [], "estimated": True})
        unique = {(i["from_api"] or "", i["to_api"] or ""): i for i in items}
        for pair, locations in package_sites.items():
            unique[pair]["package_sites"] = [{"file": file, "line": line} for file, line in sorted(locations)]
        return [unique[k] for k in sorted(unique)]

    def _logical_edges(self, index: ApiIndex) -> list[Json]:
        rows = []
        for (source, target), calls in sorted(self.logical_receivers.items()):
            pairs = {}
            for call in calls:
                receiver = call['http_call']['forwarding']['receiver']
                to_api = index.find(self.nodes[target]['group'], receiver)
                if to_api is None:
                    continue
                from_api = index.find(self.nodes[source]['group'], call.get('entry_api'))
                pairs[(from_api or '', to_api)] = self._api_item(index, from_api, to_api, False)
            if pairs:
                rows.append({'id': f'{source}->{target}#http:logical_receiver',
                    'source': source, 'target': target, 'kind': 'http', 'stage': 'logical_receiver',
                    'code': 'resolved', 'observed': False, 'count': 0,
                    'apis': [pairs[key] for key in sorted(pairs)],
                    'tables': [], 'labels': [], 'labels_estimated': False})
        return rows

    def _db_tables(self, inventory: Json, source: str, target: str) -> tuple[list[Json], list[str]]:
        """Tables and estimated labels of a database edge, from the APIs' code db_access (chapter 10)."""
        group = self.nodes[source].get("group")
        tables: dict[tuple, set[str]] = {}
        labels: set[str] = set()
        for api in inventory["sade.apis"]:
            if self.names.group(api["sade.service"]) != group or not api["sade.code"]:
                continue
            for access in api["sade.code"]["db_access"]:
                if access["database"] != target:
                    continue
                operation = access["operation"]
                roles = {}
                for statement in access.get("statements") or []:
                    for referenced in statement.get("tables") or []:
                        key = (referenced["name"], referenced.get("schema") or "")
                        roles.setdefault(key, set()).add(referenced["access"])
                for table in access["tables"] or []:
                    key = (table["name"], table.get("schema") or "")
                    # an access whose operation is unknown adds nothing to a table it reads or writes known
                    table_roles = (roles.get(key) or {operation}) - {None} or {None}
                    role = "read_write" if "read_write" in table_roles or len(table_roles) > 1 else next(iter(table_roles))
                    tables.setdefault((key[0], key[1], role or ""), set()).add(api["sade.api_key"])
                # write sends request fields, read returns response fields, unknown counts both
                directions = {"read": {"response"}, "write": {"request"}}.get(operation, {"request", "response"})
                labels |= {label for f in api["sade.fields"] if f["direction"] in directions for label in f["sensitive"]["labels"]}
        for (name, schema, operation), by_api in list(tables.items()):
            if operation:
                continue
            # an API's unknown-operation access to a table it also reads or writes known is that same access
            known = set().union(*(apis for (n, s, o), apis in tables.items() if (n, s) == (name, schema) and o))
            by_api -= known
            if not by_api:
                del tables[(name, schema, operation)]
        rows = [
            {"name": name, "schema": schema or None, "operation": operation or None, "by_api": sorted(by_api)}
            for (name, schema, operation), by_api in sorted(tables.items())
        ]
        return rows, sorted(labels)

    # ---- result -------------------------------------------------------------------------------

    def build(self, inventory: Json, index: ApiIndex) -> Json:
        self._outside_apis = {}
        for api in inventory["sade.apis"]:
            if api.get("sade.external_target"):
                self._outside_apis.setdefault(api["sade.service"], []).append(api)
        for name in self.names.all_display():
            self._service(name)
        db_access = self._add_code_edges()
        self._add_log_edges(db_access)

        sensitive_groups, public_groups, bypass_groups = set(), set(), set()
        for api in inventory["sade.apis"]:
            group = self.names.group(api["sade.service"])
            if api["sade.sensitive_labels"]:
                sensitive_groups.add(group)
            if api.get("sade.access_scope") == "public":
                public_groups.add(group)
            if api["sade.gateway_bypass"] is True:
                bypass_groups.add(group)
        # one more basis beside the access scope: the code scan's multi-hop way in (edge gateway -> gateway -> service)
        public_groups |= {self.names.group(api["service"]["name"]) for code in self.inputs.codes()
                          for api in (code.code_inventory or {}).get("apis") or [] if code_way_in(api)}
        nodes = []
        for node_id in sorted(self.nodes):
            node = self.nodes[node_id]
            if node["type"] == "service":
                sources = self.names.sources(node["label"])
                group = node["group"]
                sensitive, bypass = group in sensitive_groups, group in bypass_groups
                exposed = group in public_groups
            else:
                sources = {s: s in node["sources"] for s in ("code", "spec", "log")}
                sensitive = exposed = bypass = False
            nodes.append(
                {
                    "id": node_id,
                    "type": node["type"],
                    "label": node["label"],
                    "sources": sources,
                    "hosts": sorted(node["hosts"]),
                    "ips": sorted(node["ips"])[:IP_PREVIEW],
                    "system": node["system"],
                    "sensitive": sensitive,
                    "exposed": exposed,
                    "bypass": bypass,
                    **({"address_unresolved": True} if node.get("address_unresolved") else {}),
                    **({"client_origin": {
                        **node["client_origin"],
                        "partner_cidrs": sorted(node["client_origin"]["partner_cidrs"]),
                        "reasons": sorted(node["client_origin"]["reasons"]),
                        "ip_count": None if node["unknown_ip_total"] else len(node["ips"]),
                        "ips_truncated": (None if node["client_origin"]["scope"] == "legacy" else
                            node["unknown_ip_total"] or len(node["ips"]) > IP_PREVIEW),
                        "ip_snapshot": self._ip_snapshot(node_id, node),
                    }} if "client_origin" in node else {}),
                }
            )

        edges = []
        for (source, target, kind) in sorted(self.edges):
            line = self.edges[(source, target, kind)]
            tables, labels = self._db_tables(inventory, source, target) if kind == "database" else ([], [])
            edges.append(
                {
                    "id": f"{source}->{target}#{kind}",
                    "source": source,
                    "target": target,
                    "kind": kind,
                    **line,
                    "apis": [] if kind == "database" else self._edge_apis(index, source, target, kind),
                    "tables": tables,
                    "labels": labels,
                    "labels_estimated": kind == "database",
                    **({"sites": [sites[key] for key in sorted(sites)]}
                       if (sites := self.edge_sites.get((source, target, kind))) else {}),
                    **({"issues": [issues[key] for key in sorted(issues, key=str)]}
                       if (issues := self.edge_issues.get((source, target, kind))) else {}),
                }
            )

        edges.extend(self._logical_edges(index))
        return {
            "sade.run_id": self.inputs.run_id,
            "nodes": nodes,
            "edges": edges,
            "unresolved": self._unresolved_rows(index),
            "layers": self._layers(nodes, edges),
        }

    @staticmethod
    def _layers(nodes: list[Json], edges: list[Json]) -> Json:
        def layer(edge_filter, source: str) -> Json:
            chosen = [e for e in edges if edge_filter(e)]
            node_ids = {n["id"] for n in nodes if n["sources"][source]}
            node_ids |= {e["source"] for e in chosen} | {e["target"] for e in chosen}
            return {"nodes": sorted(node_ids), "edges": [e["id"] for e in chosen]}

        return {
            "code": layer(lambda e: e["code"] is not None, "code"),
            "spec": {"nodes": sorted(n["id"] for n in nodes if n["type"] == "service" and n["sources"]["spec"]), "edges": []},
            "log": layer(lambda e: e["observed"], "log"),
        }


