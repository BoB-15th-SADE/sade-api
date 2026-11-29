"""Request hosts that a log calls a service (mapping_rules.md chapter 2, 11-29).

An access log often names the virtual host a request was sent to (`shop.example.com`, a server IP) where a service
name belongs: nginx writes the Host header, the log mapping puts it in `service.name`. Such a name is an address,
not a program. A log name is read as a request host when ALL hold:

- it is written as an IP address or a domain name (two or more DNS labels, the last one alphabetic),
- every row of it was written by one program (log_flow `sade.services[].hosts`, read without a Kubernetes pod
  suffix, has exactly one entry): the gateway that received the requests. Two pods of one Deployment
  (`nginx-7d9f8b6c4-x2kqp`, `nginx-7d9f8b6c4-q5wtz`) are one writer, `nginx`, as they are one service,
- nothing says it is a program. A dotted name can be a program's own name, so these keep it a service:
  - code declares it: a code service name or a name a code scan read for one (`aliases`).
  - a person merged it into a service (`service_aliases`), unless another program the code knows (a gateway such as
    nginx) wrote its rows: people merge a spec uploaded under its domain, and that domain is still where requests came
    in. A spec's upload label alone does not count either.
  - its form is a service-discovery name: Kubernetes `<service>.<namespace>.svc[.<cluster domain>]`, Consul
    `<service>.service.consul`; or a reverse-DNS program name whose first label is a top-level domain
    (`com.acme.orders`, `org.acme.orders`). These two forms are narrow guesses, not a general rule.

Its rows and the calls it makes then belong to that writer, and Flow draws clients -> host -> writer. The rows keep
the name the log stored in `sade.request_host`, which is what the stored log rows must be queried by.
"""

import dataclasses
import ipaddress
import re

from sade_common.log_services import POD_SUFFIX

from .model import Json, MappingInputs

ENTRY_KEY = "sade.entry_hosts"  # set on the rewritten log_flow only; never stored
REQUEST_HOST = "sade.request_host"  # on a moved log row: the name the log stored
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


def entry_hosts(log_flow: Json | None, declared: set[str] = frozenset(), code_services: set[str] = frozenset(),
                merged: dict[str, str] | None = None) -> dict[str, str]:
    """{request host: the one machine that wrote its rows}.

    A name a person merged into a service stays that service, unless another program the code knows (a gateway such
    as nginx) wrote its rows: then the rule was about a spec uploaded under the domain, and the log rows are still the
    requests that gateway received."""
    merged = merged or {}
    found = {}
    for service in (log_flow or {}).get("sade.services") or []:
        name = service.get("sade.service")
        writers = {_POD.sub("", host) for host in service.get("hosts") or []}
        if not (isinstance(name, str) and is_address(name) and len(writers) == 1):
            continue
        writer = writers.pop()
        if writer == name:
            continue
        if not is_ip(name):
            if is_program_name(name) or name in declared:
                continue
            if name in merged and not (writer in code_services and writer != merged[name]):
                continue
        found[name] = writer
    return found


def with_entry_hosts(inputs: MappingInputs) -> tuple[MappingInputs, dict[str, str]]:
    """Inputs where a request host's rows, services row and outgoing calls carry its writer's name.

    Calls from clients keep the host as their target (client origins are counted per exact target), and so do the
    client rows of `sade.clients`; FlowBuilder draws them through a host node.
    """
    declared, services, merged = declared_names(inputs)
    hosts = entry_hosts(inputs.log_flow, declared, services, merged)
    if not hosts:
        return inputs, hosts
    owner = lambda name: hosts.get(name, name)  # noqa: E731
    log_inventory = inputs.log_inventory
    if log_inventory:
        rows = []
        for row in log_inventory.get("sade.apis") or []:
            if row.get("sade.service") in hosts:
                row = {**row, "sade.service": owner(row["sade.service"]), REQUEST_HOST: row["sade.service"]}
            rows.append(row)
        log_inventory = {**log_inventory, "sade.apis": rows}
    log_flow = dict(inputs.log_flow)
    services: dict[str, Json] = {}
    for service in log_flow.get("sade.services") or []:
        name = owner(service["sade.service"])
        merged = services.setdefault(name, {**service, "sade.service": name, "hosts": []})
        merged["hosts"] = sorted(set(merged["hosts"]) | set(service.get("hosts") or []))
    log_flow["sade.services"] = [services[name] for name in sorted(services)]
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
    log_flow[ENTRY_KEY] = dict(hosts)
    return dataclasses.replace(inputs, log_inventory=log_inventory, log_flow=log_flow), hosts
