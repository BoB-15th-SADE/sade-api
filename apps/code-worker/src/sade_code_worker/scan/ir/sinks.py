"""Privacy sink filling: an HTTP sink of the privacy flows takes its target, method and request path from the link
calculator, keyed by the Call fact at (file, call start byte) (ir/output.py). The privacy tracking itself is untouched;
only those three sink fields are computed again.

A flow's sink names its call by file and start byte (the Python engine), else by file and line: then the one Call fact
on that line gives the start byte.
  kept              no Call fact at that start byte or with a start byte on that line (another language's call, or one
                    no adapter records), or several on the line when the sink gives only the line
  not filled        the link is ambiguous, or the address is unresolved: the sink keeps the analyzer's values
  filled            otherwise: the linked service and the path of the API it reaches (the service's own path, the one
                    its Inventory row carries; decision 6), else the external host and the request path
"""


def proposed(links) -> tuple[dict | None, str | None]:
    """The sink fields one call site's links give, or the reason they give none."""
    found = {(link.service or link.host, link.call.method, (link.target_api or {}).get("path") or link.path)
             for link in links if not link.ambiguous and (link.service or link.host)}
    if any(link.ambiguous for link in links):
        return None, "several services match the address"
    if not found:
        reasons = sorted({reason for link in links for reason in link.reasons})
        return None, "the address is unresolved" + (f" ({'; '.join(reasons)})" if reasons else "")
    if len(found) > 1:
        return None, "the call site sends requests to several targets"
    target, method, path = next(iter(found))
    return {key: value for key, value in (("target", target), ("method", method), ("path", path))
            if value is not None}, None
