"""Request hosts that a log calls a service (mapping_rules.md chapter 2, 11-29).

An access log often names the virtual host a request was sent to (`shop.example.com`, a server IP) where a service
name belongs: nginx writes the Host header, the log mapping puts it in `service.name`. Such a name is an address,
not a program. A log name is read as a request host when ALL hold:

- it is written as an IP address or a domain name (two or more DNS labels, the last one alphabetic),
- its rows were written by programs that receive requests for it (log_flow `sade.services[].hosts`, read without a
  Kubernetes pod suffix):
  - one writer: the gateway that received the requests. Two pods of one Deployment (`nginx-7d9f8b6c4-x2kqp`,
    `nginx-7d9f8b6c4-q5wtz`) are one writer, `nginx`, as they are one service.
  - several writers, each a program the logs know: a machine that also writes rows under a plain service name
    (`orders`, `pay`) is that service. An internal host `api.internal.example.com` that orders and pay both log is
    then one host in front of two services, and each API row goes to the services that wrote it (log_inventory
    `sade.writers`). Writers the logs do not know (`web-01`, `web-02` writing only the domain's rows) keep the name a
    service: that is one program on several machines, not a host.
- nothing says it is a program. A dotted name can be a program's own name, so these keep it a service:
  - code declares it: a code service name or a name a code scan read for one (`aliases`).
  - a person merged it into a service (`service_aliases`), unless another program the code knows (a gateway such as
    nginx) wrote its rows: people merge a spec uploaded under its domain, and that domain is still where requests came
    in. A spec's upload label alone does not count either.
  - its form is a service-discovery name: Kubernetes `<service>.<namespace>.svc[.<cluster domain>]`, Consul
    `<service>.service.consul`; or a reverse-DNS program name whose first label is a top-level domain
    (`com.acme.orders`, `org.acme.orders`). These two forms are narrow guesses, not a general rule.

Its rows and the calls it makes then belong to its writer, and Flow draws clients -> host -> writer (one line per
writer). The rows keep the name the log stored in `sade.request_host`, which is what the stored log rows must be
queried by. A row several of the writers logged (`/health` on both) goes to each of them with its whole count: the
log counts it per name, not per writer.
"""

import dataclasses
import ipaddress
import re

from sade_common.log_services import POD_SUFFIX

from .model import Json, MappingInputs

ENTRY_KEY = "sade.entry_hosts"  # {host: {writer service: calls}} on the rewritten log_flow only; never stored
REQUEST_HOST = "sade.request_host"  # on a moved log row: the name the log stored
WRITERS = "sade.writers"  # on a log_inventory row of an address-named service: the machines that logged it
_POD = re.compile(POD_SUFFIX)
_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
# First labels of reverse-DNS program names (`com.acme.orders`). Only generic top-level domains: hostnames often
# start with a country code (`kr.shop.com`) or a word like `dev` or `app`, almost never with these three.
_REVERSE_DNS_FIRST = frozenset({"com", "org", "net"})


def is_address(name: str) -> bool:
    if is_ip(name):
        return True
    labels = name.rstrip(".").split(".")
    return len(labels) >= 2 and all(_LABEL.match(label) for label in labels) and labels[-1].isalpha()


def is_program_name(name: str) -> bool:
    """A dotted name whose form says it names a program (see the module docstring)."""
    labels = [label.lower() for label in name.rstrip(".").split(".")]
    if len(labels) >= 3 and labels[2] == "svc":  # <service>.<namespace>.svc[.cluster.local]
        return True
    if labels[-2:] == ["service", "consul"]:
        return True
    return labels[0] in _REVERSE_DNS_FIRST


def is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def declared_names(inputs: MappingInputs) -> tuple[set[str], set[str], dict[str, str]]:
    """(names code declares for a service, code service names, {name a person merged: the service it went into})."""
    declared: set[str] = set()
    services: set[str] = set()
    for code in inputs.codes():
        services.update(api["service"]["name"] for api in (code.code_inventory or {}).get("apis") or [])
        for node in ((code.code_flow or {}).get("nodes") or {}).values():
            if node.get("kind") == "service":
                services.add(node["name"])
                declared.update(other["name"] for other in node.get("aliases") or [])
    declared |= services
    merged = {alias["alias"]: alias["service"] for alias in inputs.settings.get("service_aliases") or []}
    declared |= set(merged.values())
    return declared, services, merged


def _machine(host: str) -> str:
    return _POD.sub("", host)


def writer_services(log_flow: Json | None) -> dict[str, str]:
    """{machine: the one plain service it writes rows for}: what a machine named only by a container ID is."""
    found: dict[str, set[str]] = {}
    for service in (log_flow or {}).get("sade.services") or []:
        name = service.get("sade.service")
        if isinstance(name, str) and not is_address(name):
            for host in service.get("hosts") or []:
                found.setdefault(_machine(host), set()).add(name)
    return {machine: next(iter(names)) for machine, names in found.items() if len(names) == 1}


def entry_hosts(log_flow: Json | None, declared: set[str] = frozenset(), code_services: set[str] = frozenset(),
                merged: dict[str, str] | None = None) -> dict[str, tuple[str, ...]]:
    """{request host: the services that wrote its rows, sorted}.

    A name a person merged into a service stays that service, unless another program the code knows (a gateway such
    as nginx) wrote its rows: then the rule was about a spec uploaded under the domain, and the log rows are still the
    requests that gateway received."""
    merged = merged or {}
    programs = writer_services(log_flow)
    found = {}
    for service in (log_flow or {}).get("sade.services") or []:
        name = service.get("sade.service")
        machines = {_machine(host) for host in service.get("hosts") or []}
        if not (isinstance(name, str) and is_address(name) and machines):
            continue
        if len(machines) == 1:
            writers = {programs.get(m, m) for m in machines}
        elif all(m in programs for m in machines):
            writers = {programs[m] for m in machines}
        else:
            continue
        if name in writers:
            continue
        if not is_ip(name):
            if is_program_name(name) or name in declared:
                continue
            if name in merged and not any(w in code_services and w != merged[name] for w in writers):
                continue
        found[name] = tuple(sorted(writers))
    return found


def _row_writers(row: Json, writers: tuple[str, ...], programs: dict[str, str]) -> list[str]:
    """The request host's writers that logged this row; all of them when the row does not say."""
    if len(writers) == 1:
        return list(writers)
    logged = {programs.get(_machine(m)) for m in row.get(WRITERS) or []} & set(writers)
    return sorted(logged) or list(writers)


def with_entry_hosts(inputs: MappingInputs) -> tuple[MappingInputs, dict[str, tuple[str, ...]]]:
    """Inputs where a request host's rows, services row and outgoing calls carry its writers' names.

    Calls from clients keep the host as their target (client origins are counted per exact target), and so do the
    client rows of `sade.clients`; FlowBuilder draws them through a host node. A host with several writers also stays
    the target of service calls, and its own outgoing calls keep its name: the log does not say which writer made them.
    """
    declared, services, merged = declared_names(inputs)
    hosts = entry_hosts(inputs.log_flow, declared, services, merged)
    if not hosts:
        return inputs, hosts
    programs = writer_services(inputs.log_flow)
    owner = lambda name: hosts[name][0] if len(hosts.get(name, ())) == 1 else name  # noqa: E731
    received: dict[str, dict[str, int]] = {name: {w: 0 for w in writers} for name, writers in hosts.items()}
    log_inventory = inputs.log_inventory
    if log_inventory:
        rows = []
        for row in log_inventory.get("sade.apis") or []:
            name = row.get("sade.service")
            if name not in hosts:
                rows.append(row)
                continue
            for writer in _row_writers(row, hosts[name], programs):
                received[name][writer] += int(row.get("sade.calls") or 0)
                rows.append({**row, "sade.service": writer, REQUEST_HOST: name})
        log_inventory = {**log_inventory, "sade.apis": rows}
    log_flow = dict(inputs.log_flow)
    by_name: dict[str, Json] = {}
    for service in log_flow.get("sade.services") or []:
        if len(hosts.get(service["sade.service"], ())) > 1:
            continue  # its machines are its writers' machines
        name = owner(service["sade.service"])
        row = by_name.setdefault(name, {**service, "sade.service": name, "hosts": []})
        row["hosts"] = sorted(set(row["hosts"]) | set(service.get("hosts") or []))
    log_flow["sade.services"] = [by_name[name] for name in sorted(by_name)]
    calls: dict[tuple, Json] = {}
    for call in log_flow.get("sade.calls") or []:
        if call.get("from") != "clients":
            call = {**call, "from": owner(call["from"])}
            if call.get("to_type") == "service":
                call["to"] = owner(call["to"])
        key = tuple(sorted((k, str(v)) for k, v in call.items() if k != "count"))
        if key in calls:
            calls[key]["count"] = int(calls[key].get("count") or 0) + int(call.get("count") or 0)
        else:
            calls[key] = dict(call)
    log_flow["sade.calls"] = list(calls.values())
    log_flow[ENTRY_KEY] = received
    return dataclasses.replace(inputs, log_inventory=log_inventory, log_flow=log_flow), hosts
