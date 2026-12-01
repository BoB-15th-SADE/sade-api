"""Shared bearer credentials and dashboard sessions for the CodeScan API."""

import hmac
import os
import re
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from sade_backend import problems


TOKEN_ENV = "SADE_CODE_SCAN_API_TOKEN"
COOKIE = "__Host-sade-code-scan"
SESSION_SECONDS = 3600
NO_STORE = {"Cache-Control": "no-store"}
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
_SESSION = re.compile(r"([0-9]{1,12})\.([0-9a-f]{64})")

bearer = HTTPBearer(auto_error=False, scheme_name="CodeScanBearer",
                    description="The configured SADE CodeScan API token. The dashboard also accepts a session cookie.")
Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
router = APIRouter(prefix="/sources/code/auth", tags=["CodeScan authentication"])


class CodeScanAuthView(BaseModel):
    required: bool
    authenticated: bool


def _configured_token() -> str:
    token = os.environ.get(TOKEN_ENV, "")
    if token and not _TOKEN.fullmatch(token):
        raise problems.ProblemException(503, f"Configure {TOKEN_ENV} with a valid random URL-safe token.",
                                        headers=NO_STORE)
    return token


def _unauthorized() -> problems.ProblemException:
    return problems.ProblemException(401, "A valid SADE CodeScan token or dashboard session is required.",
                                     headers={**NO_STORE, "WWW-Authenticate": "Bearer"})


def _matches(token: str, credentials: HTTPAuthorizationCredentials | None) -> bool:
    provided = credentials.credentials if credentials else ""
    return _TOKEN.fullmatch(provided) is not None and hmac.compare_digest(token, provided)


def _signature(token: str, expires: str) -> str:
    return hmac.digest(token.encode("ascii"), f"sade-code-scan-session:{expires}".encode("ascii"), "sha256").hex()


def _authenticated(token: str, request: Request, credentials: HTTPAuthorizationCredentials | None) -> bool:
    if not token:
        return True
    if "authorization" in request.headers:
        return _matches(token, credentials)
    signed = _SESSION.fullmatch(request.cookies.get(COOKIE, ""))
    return bool(signed and int(signed[1]) > time.time()
                and hmac.compare_digest(_signature(token, signed[1]), signed[2]))


def require_access(request: Request, response: Response, credentials: Credentials) -> None:
    response.headers.update(NO_STORE)
    token = _configured_token()
    if not _authenticated(token, request, credentials):
        raise _unauthorized()
    if token and credentials is None and request.method not in {"GET", "HEAD", "OPTIONS"}:
        site = request.headers.get("sec-fetch-site")
        origin = request.headers.get("origin")
        host = request.headers.get("host")
        if site not in (None, "same-origin") or (site is None and origin not in (None, f"https://{host}")):
            raise problems.ProblemException(403, "Cross-origin CodeScan changes require bearer authentication.",
                                            headers=NO_STORE)


def can_read_generated_specs(request: Request, credentials: HTTPAuthorizationCredentials | None) -> bool:
    token = os.environ.get(TOKEN_ENV, "")
    return (not token or _TOKEN.fullmatch(token) is not None) and _authenticated(token, request, credentials)


@router.get("", response_model=CodeScanAuthView, responses=problems.responses(503), openapi_extra={"security": [{}]})
def status(request: Request, response: Response, credentials: Credentials):
    response.headers.update(NO_STORE)
    token = _configured_token()
    return {"required": bool(token), "authenticated": _authenticated(token, request, credentials)}


@router.post("", status_code=204, responses=problems.responses(401, 503))
def start_session(response: Response, credentials: Credentials):
    response.headers.update(NO_STORE)
    token = _configured_token()
    if not token:
        return
    if not _matches(token, credentials):
        raise _unauthorized()
    expires = str(int(time.time()) + SESSION_SECONDS)
    response.set_cookie(COOKIE, f"{expires}.{_signature(token, expires)}", max_age=SESSION_SECONDS,
                        secure=True, httponly=True, samesite="strict")


@router.delete("", status_code=204)
def end_session(response: Response):
    response.headers.update(NO_STORE)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
