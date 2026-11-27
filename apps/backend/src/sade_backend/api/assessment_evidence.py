"""Assessment attachments and human review API for the change-management pilot."""
import hmac
import json
import os
import re
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import quote
from uuid import UUID

from cryptography.fernet import Fernet
from fastapi import APIRouter, Depends, File, Form, Response, UploadFile
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from sade_backend import db, problems
from sade_backend.services import assessment_evidence as evidence

router = APIRouter(prefix="/assessment-evidence", tags=["assessment-evidence"])
bearer = HTTPBearer(auto_error=False, scheme_name="AssessmentEvidenceReviewer")
Kind = Literal["procedure", "records", "mixed"]
ReviewStatus = Literal["satisfied", "unsatisfied", "insufficient", "not_applicable"]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Metadata = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]


def reviewer_tokens():
    raw = os.environ.get("SADE_EVIDENCE_REVIEWERS", "")
    try:
        mapping = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    if not isinstance(mapping, dict) or not all(
        re.fullmatch(r"[\w.@-]{1,80}", name) and isinstance(token, str) and
        re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token)
        for name, token in mapping.items()
    ):
        return {}
    return mapping if len(set(mapping.values())) == len(mapping) else {}


def storage_ready():
    key = os.environ.get("SADE_SECRET_KEY")
    if not key:
        return False
    try:
        Fernet(key.encode("ascii"))
    except (ValueError, UnicodeError):
        return False
    return True


def authorized_reviewer(
    response: Response, auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> str:
    response.headers["Cache-Control"] = "no-store"
    reviewers = reviewer_tokens()
    if not reviewers or not storage_ready():
        raise problems.ProblemException(503, "증적 검토가 설정되지 않았습니다.")
    provided = auth.credentials if auth else ""
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", provided):
        raise problems.ProblemException(401, "증적 검토자 토큰을 확인해 주세요.")
    matches = [name for name, token in reviewers.items() if hmac.compare_digest(token, provided)]
    if not matches:
        raise problems.ProblemException(401, "증적 검토자 토큰을 확인해 주세요.")
    return matches[0]


Reviewer = Annotated[str, Depends(authorized_reviewer)]


class Availability(BaseModel):
    enabled: bool


class DocumentForm(BaseModel):
    kind: Kind
    scope: Label
    version: Metadata = ""
    period: Metadata = ""


class DocumentView(DocumentForm):
    id: UUID
    filename: str
    uploader: str
    uploaded_at: datetime


class PageExcerpt(BaseModel):
    page: int
    text: str


class DocumentPages(BaseModel):
    pages: list[PageExcerpt]


class SuggestionInput(BaseModel):
    pages: list[Annotated[int, Field(ge=1, le=evidence.MAX_PAGES)]] = Field(min_length=1, max_length=5)


class Suggestion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check_id: str = Field(max_length=20)
    page: int = Field(ge=1, le=evidence.MAX_PAGES)
    quote: str = Field(min_length=1, max_length=500)
    note: str = Field(min_length=1, max_length=300)


class Suggestions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suggestions: list[Suggestion] = Field(max_length=10)


class LinkInput(BaseModel):
    document_id: UUID
    check_id: str = Field(max_length=20)
    page: int = Field(ge=1, le=evidence.MAX_PAGES)
    quote: str = Field(default="", max_length=500)


class LinkView(LinkInput):
    id: UUID
    linked_by: str
    linked_at: datetime


class EvidenceReviewInput(BaseModel):
    status: ReviewStatus
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1500)]
    link_ids: list[UUID] = Field(max_length=50)
    base_version: int = Field(ge=0, lt=2147483647)


class ReviewView(BaseModel):
    check_id: str
    version: int
    status: ReviewStatus
    reason: str
    link_ids: list[UUID]
    reviewer: str
    reviewed_at: datetime


class EvidenceState(BaseModel):
    documents: list[DocumentView]
    links: list[LinkView]
    reviews: list[ReviewView]


@router.get("/availability", response_model=Availability)
def availability(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"enabled": bool(reviewer_tokens()) and storage_ready()}


@router.get("", response_model=EvidenceState)
def state(reviewer: Reviewer):
    with db.connection() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        return evidence.list_state(conn)


@router.post("", response_model=DocumentView, status_code=201)
def upload(
    reviewer: Reviewer,
    file: Annotated[UploadFile, File()],
    kind: Annotated[Kind, Form()],
    scope: Annotated[Label, Form()],
    version: Annotated[Metadata, Form()] = "",
    period: Annotated[Metadata, Form()] = "",
):
    filename = (file.filename or "").replace("\\", "/").split("/")[-1]
    if not filename.lower().endswith(".pdf") or len(filename) > 160 or any(ord(c) < 32 for c in filename):
        raise problems.ProblemException(422, "PDF 파일을 선택해 주세요.")
    content = file.file.read(evidence.MAX_BYTES + 1)
    if len(content) > evidence.MAX_BYTES:
        raise problems.ProblemException(413, "2 MiB 이하의 PDF를 올려 주세요.")
    if not content.startswith(b"%PDF-"):
        raise problems.ProblemException(422, "PDF 파일을 선택해 주세요.")
    pages = evidence.extract_pages(content)
    form = DocumentForm(kind=kind, scope=scope, version=version, period=period)
    with db.connection() as conn:
        return evidence.store_document(conn, content=content, pages=pages, filename=filename, form=form, reviewer=reviewer)


@router.get("/{document_id}/file", response_class=Response,
            responses={200: {"content": {"application/pdf": {}}}})
def original(document_id: UUID, reviewer: Reviewer):
    with db.connection() as conn:
        filename, content = evidence.get_original(conn, document_id)
    return Response(content, media_type="application/pdf", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename, safe='')}",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    })


@router.get("/{document_id}/pages", response_model=DocumentPages)
def pages(document_id: UUID, reviewer: Reviewer):
    with db.connection() as conn:
        document = evidence.get_document(conn, document_id)
    return {"pages": [{"page": n, "text": text} for n, text in enumerate(evidence.excerpts(document), 1)]}


@router.post("/{document_id}/suggestions", response_model=Suggestions)
def propose(document_id: UUID, body: SuggestionInput, reviewer: Reviewer):
    # Evidence is private. Dashboard settings (including custom provider URLs) do not choose its recipient.
    key = os.environ.get("SADE_AI_GEMINI_KEY")
    if not key:
        raise problems.ProblemException(409, "증적 제안을 사용하려면 서버에 Gemini 연결을 설정해 주세요.")
    with db.connection() as conn:
        document = evidence.get_document(conn, document_id)
        selected = evidence.selected_pages(document, dict.fromkeys(body.pages))
    return evidence.suggest(document, selected, key, Suggestions)


@router.post("/links", response_model=LinkView, status_code=201)
def attach(body: LinkInput, reviewer: Reviewer):
    with db.connection() as conn:
        return evidence.attach(conn, body, reviewer)


@router.post("/reviews/{check_id}", response_model=ReviewView)
def review(check_id: str, body: EvidenceReviewInput, reviewer: Reviewer):
    with db.connection() as conn:
        return evidence.save_review(conn, check_id, body, reviewer)
