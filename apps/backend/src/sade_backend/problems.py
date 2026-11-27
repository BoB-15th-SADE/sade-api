"""Every error leaves as RFC 9457 problem+json (api.md 1장 오류)."""

import logging
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException
from sade_common.secrets import SecretKeyError

log = logging.getLogger(__name__)

MEDIA_TYPE = "application/problem+json"


class ProblemException(HTTPException):
    """An HTTPException that can carry field errors (`errors: [{loc, msg}]`)."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        errors: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.errors = errors


def problem_body(
    status: int, *, detail: str | None = None, instance: str | None = None, errors: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {"type": "about:blank", "title": HTTPStatus(status).phrase, "status": status}
    if detail:
        body["detail"] = detail
    if instance:
        body["instance"] = instance
    if errors:
        body["errors"] = errors
    return body


def problem_response(
    request: Request,
    status: int,
    *,
    detail: str | None = None,
    errors: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    # instance is the path only: the query may hold search text.
    body = problem_body(status, detail=detail, instance=request.url.path, errors=errors)
    return JSONResponse(body, status_code=status, media_type=MEDIA_TYPE, headers=headers)


def validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    # Input values are left out on purpose; only where and why.
    return [{"loc": list(e.get("loc", ())), "msg": e.get("msg", "")} for e in exc.errors()]


async def _http_exception(request: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, str) and exc.detail != HTTPStatus(exc.status_code).phrase else None
    return problem_response(
        request, exc.status_code, detail=detail, errors=getattr(exc, "errors", None), headers=exc.headers
    )


async def _validation_exception(request: Request, exc: RequestValidationError) -> JSONResponse:
    return problem_response(request, 422, detail="Request validation failed", errors=validation_errors(exc))


async def _secret_key_error(request: Request, exc: SecretKeyError) -> JSONResponse:
    log.error("SADE_SECRET_KEY problem on %s %s: %s", request.method, request.url.path, exc)
    return problem_response(request, 500, detail="서버 암호화 키(SADE_SECRET_KEY)가 없거나 형식이 잘못돼 연결 정보를 저장하거나 읽지 못했습니다. "
                            ".env의 SADE_SECRET_KEY(44자)를 확인하고 SADE를 다시 시작해 주세요.")


async def _unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
    log.error("Unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
    return problem_response(request, 500)


def install(app: FastAPI) -> None:
    app.add_exception_handler(HTTPException, _http_exception)
    app.add_exception_handler(RequestValidationError, _validation_exception)
    app.add_exception_handler(SecretKeyError, _secret_key_error)
    app.add_exception_handler(Exception, _unhandled_exception)


# For route `responses=`: documents the problem+json shape in OpenAPI.
def responses(*codes: int) -> dict[int | str, dict[str, Any]]:
    from sade_backend.models import Problem

    # Python 3.13 renamed these phrases. Keep the published OpenAPI descriptions stable.
    published = {413: "Request Entity Too Large", 422: "Unprocessable Content"}
    return {code: {"model": Problem, "content": {MEDIA_TYPE: {}},
                   "description": published.get(code, HTTPStatus(code).phrase)} for code in codes}
