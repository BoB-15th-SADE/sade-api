"""The PHP adapter's side of the shared IR (stage 6, shadow): Laravel, Symfony and Slim rows and HTTP calls as the
analyzer already read them. Nothing here changes what the analyzer lists."""

import re

from sade_code_worker.scan.ir.facts import Call, Literal, Location, Status, Unknown, UNRESOLVED

UNREAD = "URL is not a static absolute http(s) address"


def record_call(ledger, sink, service: str) -> None:
    """A Call fact for one HTTP sink. The analyzer reads only a static absolute http(s) URL (php/__init__._flows);
    anything else stays Unknown, as its edge stays unresolved."""
    site, start = sink.site, getattr(sink, "start", None)
    read = sink.url is not None and re.match(r"https?://", sink.url) is not None
    url = [Literal(sink.url)] if read else [Unknown(UNREAD)]
    where = f"{site['file']}:{start if start is not None else site['line']}"
    ledger.call(Call(f"{service}:{where}:{sink.method}:{url!r}", service, "php", Location(site["file"], site["line"], start),
                     sink.method, url, sink.library, status=Status() if read else Status(UNRESOLVED, UNREAD)))
