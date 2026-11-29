"""Request hosts that a log calls a service (mapping_rules.md chapter 2, 11-29).

An access log often names the virtual host a request was sent to (`shop.example.com`, a server IP) where a service
name belongs: nginx writes the Host header, the log mapping puts it in `service.name`. Such a name is an address,
not a program. A log name is read as a request host when BOTH hold:

- it is written as an IP address or a domain name (two or more DNS labels, the last one alphabetic), and
- every row of it was written by one machine (log_flow `sade.services[].hosts` has exactly one entry): the gateway
  that received the requests.

Its rows and the calls it makes then belong to that writer, and Flow draws clients -> host -> writer. Program names
(Compose keys, Kubernetes Service names, container names) are DNS labels without dots, so they never match.
"""

import dataclasses
import ipaddress
import re

from .model import Json, MappingInputs

ENTRY_KEY = "sade.entry_hosts"  # set on the rewritten log_flow only; never stored
_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    labels = name.rstrip(".").split(".")
    return len(labels) >= 2 and all(_LABEL.match(label) for label in labels) and labels[-1].isalpha()


def entry_hosts(log_flow: Json | None) -> dict[str, str]:
    """{request host: the one machine that wrote its rows}."""
    found = {}
    for service in (log_flow or {}).get("sade.services") or []:
        name, writers = service.get("sade.service"), service.get("hosts") or []
        if isinstance(name, str) and is_address(name) and len(set(writers)) == 1 and writers[0] != name:
            found[name] = writers[0]
    return found


def with_entry_hosts(inputs: MappingInputs) -> tuple[MappingInputs, dict[str, str]]:
    """Inputs where a request host's rows, services row and outgoing calls carry its writer's name.

    Calls from clients keep the host as their target (client origins are counted per exact target), and so do the
    client rows of `sade.clients`; FlowBuilder draws them through a host node.
    """
    hosts = entry_hosts(inputs.log_flow)
    if not hosts:
        return inputs, hosts
    owner = lambda name: hosts.get(name, name)  # noqa: E731
    log_inventory = inputs.log_inventory
    if log_inventory:
        rows = []
        for row in log_inventory.get("sade.apis") or []:
            if row.get("sade.service") in hosts:
                row = {**row, "sade.service": owner(row["sade.service"]), "sade.request_host": row["sade.service"]}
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
