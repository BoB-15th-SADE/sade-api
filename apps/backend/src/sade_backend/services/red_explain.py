"""Explain one completed Red check. The provider receives only fixed categories and an HTTP status."""
import os
import re
from typing import Annotated, Literal

from cryptography.fernet import InvalidToken
from psycopg import Error as DatabaseError
from psycopg_pool import PoolTimeout
from pydantic import StringConstraints
from sade_common.secrets import SecretKeyError

from sade_backend import db
from sade_backend.services import ai_assessments, ai_models, ai_providers


class Question(ai_models.StrictModel):
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    language: Literal["ko", "en"] = "ko"


class Explanation(ai_models.StrictModel):
    answer: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=900)]


class Reply(Explanation):
    source: Literal["local", "gemini"]
    notice: str | None = None


EXPECTED = {
    "allow": ("접근 허용", "access allowed"),
    "login_required": ("로그인 요구", "sign-in required"),
    "forbidden": ("접근 거부", "access denied"),
}
OBSERVED = {
    "fixture_returned": ("지정한 테스트 데이터가 반환됐어요.", "The expected test record was returned."),
    "login_required": ("서버가 로그인을 요구했고 테스트 데이터는 반환하지 않았어요.", "The response required sign-in and did not return the test record."),
    "forbidden": ("서버가 접근을 거부했고 테스트 데이터는 반환하지 않았어요.", "The response denied access and did not return the test record."),
    "conflicting_evidence": ("거부 상태 코드와 함께 보호 대상 테스트 데이터가 반환됐어요.", "The response carried a denial status but returned the protected test record."),
    "unknown_response": ("응답에서 예상한 테스트 데이터를 확인할 수 없었어요.", "The response did not establish the expected outcome."),
    "unreachable": ("테스트 서버의 응답을 받지 못했어요.", "The test server did not respond."),
    "credential_unavailable": ("이 역할의 테스트 계정 인증 정보를 사용할 수 없었어요.", "The test credentials for this role were unavailable."),
    "interrupted": ("점검이 끝나기 전에 중단됐어요.", "The check was interrupted before it finished."),
}
VERDICTS = {
    "match": ("정책과 일치해요.", "The result matches the policy."),
    "mismatch": ("정책과 다른 결과예요.", "The result differs from the policy."),
    "inconclusive": ("현재 증거로는 판단할 수 없어요.", "The evidence is inconclusive."),
}
NOTICES = {
    "free": ("Gemini 무료 프로젝트 사용이 확인되지 않아 저장된 결과로 설명해요.",
             "Free-tier Gemini use is unconfirmed. This explanation uses the saved result."),
    "config": ("무료 Gemini 모델 연결을 확인할 수 없어 저장된 결과로 설명해요.",
               "The free Gemini connection is unavailable. This explanation uses the saved result."),
    "quota": ("Gemini 무료 한도에 도달해 저장된 결과로 설명해요.",
              "The Gemini free quota was reached. This explanation uses the saved result."),
    "unavailable": ("Gemini에서 답변을 받지 못해 저장된 결과로 설명해요.",
                    "Gemini could not return an answer. This explanation uses the saved result."),
    "topic": ("이 창에서는 선택한 점검의 결과, 범위, 다음 확인 사항을 설명해요.",
              "This window explains the selected result, its scope, and next steps."),
}
INTENTS = {
    "next_step": r"다음|조치|해결|고치|고쳐|할\s*일|어떻게|next|fix|remediat|should|follow.up",
    "scope": r"범위|어디까지|다른.{0,8}(역할|계정|서비스)|scope|cover|other role",
    "status": r"상태\s*코드|응답\s*코드|http|status|\b[1-5][0-9]{2}\b",
    "explain": r"왜|결과|근거|설명|무슨|이유|판정|허용|거부|실패|성공|인증|권한|why|explain|result|evidence|meaning|what happened|pass|fail|allow|deni|policy",
}
SYSTEM = """Explain the indicated aspect of a single recorded access-policy check in the requested language.
Use only the supplied facts and local explanation. Give a concise plain-text answer of at most three sentences.
Respect the recorded verdict and its scope. Never infer a vulnerability, a cause, identities, or other runs.
No tools, commands, new tests, URLs, or simulated actions."""


def _facts(run: dict) -> dict:
    # Environment, paths, role labels, observations in prose and IDs can contain operator-provided values.
    status = run.get("status_code")
    return {
        "expected_access": run["expected_access"] if run.get("expected_access") in EXPECTED else "unknown",
        "observation": run["observation"] if run.get("observation") in OBSERVED else "unknown",
        "verdict": run["verdict"] if run.get("verdict") in VERDICTS else "inconclusive",
        "http_status": status if type(status) is int and 100 <= status <= 599 else None,
    }


def _local_answer(facts: dict, intent: str, language: str) -> str:
    en = language == "en"
    expected = EXPECTED.get(facts["expected_access"], ("확인 필요", "unknown"))[en]
    observed = OBSERVED.get(facts["observation"], ("관측 결과를 해석할 수 없어요.", "No recognized observation was recorded."))[en]
    verdict = VERDICTS[facts["verdict"]][en]
    status = facts["http_status"]
    status_text = f"HTTP {status}." if status else ("No HTTP status was recorded." if en else "기록된 HTTP 상태 코드가 없어요.")
    if intent == "status":
        return f"{status_text} {observed} {verdict}"
    if intent == "scope":
        return verdict + " " + ("This result covers only the selected role, test record and environment."
                                if en else "이 결과의 범위는 선택한 환경, 역할, 테스트 데이터로 한정돼요.")
    if intent == "next_step":
        if facts["observation"] == "credential_unavailable":
            action = ("선택한 역할의 테스트 계정이 연결됐는지 확인하세요.", "Check the configured test credentials for the selected role.")
        elif facts["observation"] in {"unreachable", "interrupted"}:
            action = ("점검 환경과 서버의 실행 상태를 확인하세요.", "Check that the test environment and server are running.")
        elif facts["verdict"] == "match":
            action = ("이 역할의 기대 정책이 서비스의 의도와 같은지 확인하세요.", "Confirm that the expected policy for this role matches the service requirements.")
        elif facts["verdict"] == "mismatch":
            action = ("기대 정책과 서버에서 이 역할에 적용한 접근 규칙을 대조하세요.", "Compare the expected policy with the access rule applied to this role.")
        else:
            action = ("테스트 데이터와 기대 정책이 현재 환경에 맞는지 확인하세요.", "Check that the test record and expected policy match this environment.")
        return f"{observed} {action[en]}"
    return (f"Expected {expected}. {observed} {verdict}" if en else f"기대 정책은 ‘{expected}’예요. {observed} {verdict}")


def explain(run: dict, body: Question) -> Reply:
    # Classify locally. Even secrets that do not match the existing redactor never leave this process.
    question = ai_assessments.redact_secrets(body.question).casefold()
    intent = next((name for name, pattern in INTENTS.items() if re.search(pattern, question)), None)
    facts = _facts(run)
    answer = _local_answer(facts, intent or "explain", body.language)

    def local(reason: str) -> Reply:
        return Reply(answer=answer, source="local", notice=NOTICES[reason][body.language == "en"])

    if intent is None:
        return local("topic")
    if os.getenv("SADE_RED_AI_FREE_PROJECT_CONFIRMED") != "1" or not ai_providers.free_only():
        return local("free")
    # The SDK also supports Enterprise/Vertex billing and endpoint overrides via environment variables.
    if (any(os.getenv(name, "").lower() in {"true", "1"} for name in
            ("GOOGLE_GENAI_USE_ENTERPRISE", "GOOGLE_GENAI_USE_VERTEXAI")) or os.getenv("GOOGLE_GEMINI_BASE_URL")):
        return local("config")
    try:
        with db.connection() as conn:
            row = ai_assessments.provider_row(conn, "gemini")
    except (DatabaseError, PoolTimeout):
        return local("config")
    if row["model"] != ai_providers.FREE_MODEL or row["state"] != "connected":
        return local("config")
    try:
        credential = ai_assessments.credentials(row)
        if not credential.get("api_key"):
            return local("config")
        generated, _ = ai_providers.generate(
            "gemini", row["model"], credential, row["region"], SYSTEM,
            {"intent": intent, "language": body.language, "facts": facts, "local_explanation": answer},
            Explanation, max_output_tokens=512,
        )
    except (InvalidToken, SecretKeyError, ValueError):
        return local("config")
    except ai_providers.ProviderError as exc:
        return local("quota" if exc.code == "quota_exceeded" else "unavailable")
    return Reply(answer=ai_assessments.clean(generated.answer), source="gemini")
