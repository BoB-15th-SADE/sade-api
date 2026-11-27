"""Fetch explicitly approved OpenAPI documents and directory listings."""

import ipaddress
import os
import socket
import time
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

import httpx
from fastapi import HTTPException


MAX_SPEC_BYTES = 2 * 1024 * 1024
MAX_DIRECTORY_BYTES = 256 * 1024
MAX_DIRECTORY_FILES = 20
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))


def _internal_address(host: str, port: int, public: bool = False) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}
    except (OSError, ValueError):
        raise HTTPException(502, "Specification endpoint unavailable") from None
    if not addresses:
        raise HTTPException(502, "Specification endpoint unavailable")
    normalized = {address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped
                  else address for address in addresses}
    if any(not (address.is_global if public else any(address in network for network in _INTERNAL_NETWORKS))
           for address in normalized):
        raise HTTPException(403, "Specification URL is not allowed")
    return min(normalized, key=lambda address: (address.version, int(address)))


def _parsed_url(url: str):
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port  # Also rejects malformed ports.
    except ValueError:
        raise HTTPException(422, "Invalid specification URL") from None
    if (len(url) > 2048 or url != url.strip() or any(ord(char) < 32 or ord(char) == 127 for char in url)
            or "\\" in url or "@" in parsed.netloc or "?" in url or "#" in url
            or parsed.scheme not in {"http", "https"} or not host or not parsed.path
            or parsed.username is not None or parsed.password is not None or port == 0):
        raise HTTPException(422, "Use an HTTP(S) OpenAPI JSON URL without credentials or query parameters")
    if host == "localhost" or host.endswith(".localhost") or host == "metadata.google.internal":
        raise HTTPException(403, "Specification URL is not allowed")
    return parsed


def _allowed(name: str) -> set[str]:
    return {item.strip() for item in os.environ.get(name, "").split(",") if item.strip()}


def _directory_public(url: str) -> bool:
    parsed = _parsed_url(url)
    if not parsed.path.endswith("/"):
        raise HTTPException(422, "Specification directory URL must end in /")
    if url in _allowed("SADE_SPEC_FETCH_ALLOWED_DIRECTORIES"):
        return False
    if parsed.scheme == "https" and url in _allowed("SADE_SPEC_FETCH_ALLOWED_PUBLIC_DIRECTORIES"):
        return True
    raise HTTPException(403, "Specification directory is not allowed")


def _fetch(url: str, *, public: bool = False, max_bytes: int = MAX_SPEC_BYTES, accept: str = "application/json, application/*+json") -> bytes:
    parsed = _parsed_url(url)
    host, port = parsed.hostname, parsed.port
    resolved_port = port or (443 if parsed.scheme == "https" else 80)
    target_ip = _internal_address(host, resolved_port, True) if public else _internal_address(host, resolved_port)
    target_host = f"[{target_ip}]" if target_ip.version == 6 else str(target_ip)
    target_url = urlunsplit((parsed.scheme, target_host + (f":{port}" if port else ""), parsed.path, "", ""))
    size_error = ("Specification directory listing exceeds 256 KiB" if max_bytes == MAX_DIRECTORY_BYTES
                  else "OpenAPI document exceeds 2 MiB")

    try:
        with httpx.Client(timeout=httpx.Timeout(5, connect=5), follow_redirects=False, trust_env=False) as client:
            request = client.build_request("GET", target_url,
                headers={"Accept": accept, "Host": parsed.netloc},
                extensions={"sni_hostname": host})
            response = client.send(request, stream=True)
            try:
                if response.is_redirect:
                    raise HTTPException(502, "Specification endpoint redirected")
                if response.status_code in {401, 403}:
                    raise HTTPException(422, "Specification endpoint requires authentication")
                if response.status_code != 200:
                    raise HTTPException(502, f"Specification endpoint returned HTTP {response.status_code}")
                try:
                    declared_size = int(response.headers.get("content-length", "0"))
                except ValueError:
                    declared_size = 0
                if declared_size > max_bytes:
                    raise HTTPException(413, size_error)
                chunks: list[bytes] = []
                size = 0
                deadline = time.monotonic() + 15
                for chunk in response.iter_bytes(chunk_size=65536):
                    size += len(chunk)
                    if size > max_bytes:
                        raise HTTPException(413, size_error)
                    if time.monotonic() > deadline:
                        raise HTTPException(502, "Specification endpoint timed out")
                    chunks.append(chunk)
                return b"".join(chunks)
            finally:
                response.close()
    except httpx.HTTPError:
        raise HTTPException(502, "Specification endpoint unavailable") from None


def fetch_spec(url: str) -> bytes:
    _parsed_url(url)
    if url not in _allowed("SADE_SPEC_FETCH_ALLOWED_URLS"):
        raise HTTPException(403, "Specification URL is not allowed")
    return _fetch(url)


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


def _filename(filename: str) -> str:
    if (not filename or len(filename) > 133 or not filename.endswith(".json") or filename == ".json"
            or filename.startswith(".") or any(char in filename for char in "/\\%?#")
            or any(ord(char) < 32 or ord(char) == 127 for char in filename)):
        raise HTTPException(422, "Invalid OpenAPI JSON filename")
    return filename


def discover_spec_directory(url: str) -> list[str]:
    public = _directory_public(url)
    parsed = urlsplit(url)
    html = _fetch(url, public=public, max_bytes=MAX_DIRECTORY_BYTES, accept="text/html")
    links = _Links()
    links.feed(html.decode("utf-8-sig", errors="replace"))
    names = set()
    for href in links.hrefs:
        candidate = urlsplit(urljoin(url, href))
        if (candidate.scheme != parsed.scheme or candidate.netloc != parsed.netloc or candidate.query
                or candidate.fragment or not candidate.path.startswith(parsed.path)):
            continue
        raw_name = candidate.path[len(parsed.path):]
        if not raw_name or "/" in raw_name:
            continue
        name = unquote(raw_name)
        try:
            names.add(_filename(name))
        except HTTPException:
            continue
    if not names:
        raise HTTPException(422, "No OpenAPI JSON files found in directory listing")
    if len(names) > MAX_DIRECTORY_FILES:
        raise HTTPException(413, "Specification directory has too many JSON files")
    return sorted(names)


def fetch_directory_spec(directory_url: str, filename: str) -> bytes:
    public = _directory_public(directory_url)
    filename = _filename(filename)
    return _fetch(directory_url + quote(filename, safe=""), public=public)
