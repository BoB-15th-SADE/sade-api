"""Which service a stored log row belongs to, as ClickHouse SQL. Log analysis and the backend read rows the same way.

The name comes from the log, then a saved rule (the `sade_resolved_service` function the backend creates), then
host.name. A Kubernetes Deployment's pod suffix (orders-7d9f8b6c4-x2kqp) is removed, so one service is not split
into one service per pod.
"""

# The ReplicaSet and pod suffixes use this alphabet.
POD_SUFFIX = "-[bcdfghjklmnpqrstvwxz2456789]{8,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$"


def service_expr(alias: str = "") -> str:
    p = f"{alias}." if alias else ""
    ip = f"if({p}`network.forwarded_ip` != '', {p}`network.forwarded_ip`, {p}`client.ip`)"
    return (f"replaceRegexpOne(sade_resolved_service({p}`service.name`, {p}`host.name`, {ip}, "
            f"{p}`url.path`, {p}`network.direction`), '{POD_SUFFIX}', '')")
