"""Encrypt connection tokens at rest with the deployment's Fernet key."""

import os
import re

from cryptography.fernet import Fernet
from urllib.parse import urlparse


class SecretKeyError(RuntimeError):
    """SADE_SECRET_KEY is missing or is not a Fernet key, so saved tokens cannot be written or read."""


def _cipher() -> Fernet:
    key = os.environ.get("SADE_SECRET_KEY")
    if not key:
        raise SecretKeyError("SADE_SECRET_KEY is not set")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise SecretKeyError("SADE_SECRET_KEY must be 44 characters of url-safe base64 (32 bytes)") from None


def check_key() -> None:
    """Raise SecretKeyError now rather than on the first token saved."""
    _cipher()


def encrypt(token: str) -> bytes:
    return _cipher().encrypt(token.encode("utf-8"))


def decrypt(ciphertext: bytes) -> str:
    return _cipher().decrypt(ciphertext).decode("utf-8")


def github_api_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("GitHub base URL must be HTTPS")
    if parsed.hostname == "github.com" and re.fullmatch(r"/[A-Za-z0-9-]+/?", parsed.path):
        return "https://api.github.com"
    if parsed.path not in {"", "/"}:
        raise ValueError("GitHub URL must be an origin or a GitHub.com organization or user page")
    if parsed.hostname in {"github.com", "api.github.com"}:
        return "https://api.github.com"
    if parsed.hostname.endswith(".ghe.com"):
        return "https://api." + parsed.hostname + (f":{parsed.port}" if parsed.port else "")
    return base_url.rstrip("/") + "/api/v3"
