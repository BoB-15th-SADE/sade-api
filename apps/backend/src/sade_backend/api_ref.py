"""api_ref = base64url(UTF-8 api_key) without '=' padding (api.md 3장)."""

import base64
import binascii
import re

_ALPHABET = re.compile(r"[A-Za-z0-9_-]+")


def encode(api_key: str) -> str:
    return base64.urlsafe_b64encode(api_key.encode("utf-8")).rstrip(b"=").decode("ascii")


def decode(api_ref: str) -> str:
    """Return the api_key, or raise ValueError when api_ref is not a canonical encoding."""
    if not _ALPHABET.fullmatch(api_ref) or len(api_ref) % 4 == 1:
        raise ValueError("api_ref is not base64url")
    try:
        api_key = base64.urlsafe_b64decode(api_ref + "=" * (-len(api_ref) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as e:
        raise ValueError("api_ref is not base64url UTF-8") from e
    # Unused trailing bits would let two refs name one key.
    if encode(api_key) != api_ref:
        raise ValueError("api_ref is not canonical")
    return api_key
