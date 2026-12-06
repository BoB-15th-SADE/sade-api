"""Privacy sink post-processing (stage 5, shadow): an HTTP sink of the privacy flows takes its target, method and
request path from the link calculator, keyed by the Call fact at (file, call start byte). The privacy tracking itself is
untouched; only those three sink fields are computed again.

A flow's sink names its call by file and line; the one Call fact on that line gives the start byte.
  kept, counted     no Call fact with a start byte on that line (another language's call, or one no adapter records),
                    or several (the line alone does not say which call)
  not filled        the link is ambiguous, or the address is unresolved: no target, and the reason
  filled            otherwise: the linked service and the path of the API it reaches (the service's own path, the one
                    its Inventory row carries; decision 6), else the external host and the request path
"""

from dataclasses import dataclass, field


@dataclass
class SinkReport:
    filled: list[dict] = field(default_factory=list)       # sinks whose target, method or path the links change
    not_filled: list[dict] = field(default_factory=list)   # sinks left without a target, with the reason
    unchanged: int = 0
    kept_no_call: int = 0
    kept_several_calls: int = 0

    def as_json(self) -> dict:
        return {"filled": self.filled, "not_filled": self.not_filled, "unchanged": self.unchanged,
                "kept_no_call": self.kept_no_call, "kept_several_calls": self.kept_several_calls}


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


def post_process(flows: list[dict], links) -> SinkReport:
    by_site: dict[tuple, list] = {}
    by_line: dict[tuple, set] = {}
    for link in links:
        where = link.call.location
        if where.start_byte is not None:
            by_site.setdefault((where.file, where.start_byte), []).append(link)
            by_line.setdefault((where.file, where.line), set()).add(where.start_byte)
    report, seen = SinkReport(), set()
    for flow in flows:
        sink = flow.get("sink") or {}
        if sink.get("kind") != "http":
            continue
        where = (sink.get("file"), sink.get("line"))
        before = {key: sink[key] for key in ("target", "method", "path") if key in sink}
        if (where, repr(sorted(before.items()))) in seen:
            continue                                   # several flows end at the same sink: one row
        seen.add((where, repr(sorted(before.items()))))
        starts = by_line.get(where, set())
        if len(starts) != 1:
            if starts:
                report.kept_several_calls += 1
            else:
                report.kept_no_call += 1
            continue
        after, reason = proposed(by_site[(where[0], next(iter(starts)))])
        label = f"{sink.get('call') or 'http'} {where[0]}:{where[1]}"
        if after is None:
            report.not_filled.append({"sink": label, "before": before, "reason": reason})
        elif after != before:
            report.filled.append({"sink": label, "before": before, "after": after})
        else:
            report.unchanged += 1
    return report
