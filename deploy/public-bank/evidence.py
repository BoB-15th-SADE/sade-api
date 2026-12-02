"""Public, reproducible example CI/CD receipts and scoped assessment records."""

from copy import deepcopy
from hashlib import sha256
import json

RUN = "run-public-bank-v1"
COMPARE = "run-public-bank-compare-v1"
ENVIRONMENT = "bank-demo"
VERSION = "bank-v1"
CI = ".sade-ci/sade-build-evidence.json"
CD = ".sade-ci/deploy-2/sade-build-evidence.json"
TRANSFER = ("transfer-service", "POST", "/v1/transfers")
IDENTITY = ("identity-service", "POST", "/v1/identity/verifications")
PARTNER = ("partner-service", "GET", "/open-banking/v1/accounts/{accountId}")
LEDGER = ("ledger-service", "POST", "/internal/v1/ledger/entries")
SERVICES = {row[0] for row in (TRANSFER, IDENTITY, PARTNER, LEDGER)}
PACKAGE = "@meridian/account-access"
HANDLER = """async function readAccount(request, reply) {
  const consentId = encodeURIComponent(request.headers['x-consent-id']);
  const accountId = encodeURIComponent(request.params.accountId);
  const consent = await fetch(`http://consent-service/internal/v1/consents/${consentId}`);
  if (!consent.ok) return reply.code(403).send();
  const approval = await consent.json();
  if (!approval.active || approval.accountId !== request.params.accountId) {
    return reply.code(403).send();
  }
  const account = await fetch(`http://account-service/internal/v1/accounts/${accountId}`);
  return reply.code(account.status).send(await account.json());
}
module.exports = async function registerAccountReader(app) {
  app.get('/open-banking/v1/accounts/:accountId', readAccount);
};
module.exports.readAccount = readAccount;
"""


def _canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _build(service, commit, run_id):
    # These are reproducible *fixture* build identities. No production registry is contacted.
    kind = "jar" if service == LEDGER[0] else "oci-manifest"
    identity = _canonical([kind, service, commit, VERSION])
    ci_digest = sha256(identity.encode()).hexdigest()
    deployed = identity + ":previous-release" if run_id == COMPARE and service == LEDGER[0] else identity
    return f"{VERSION}-{service}-{commit[:10]}", ci_digest, sha256(deployed.encode()).hexdigest()


def workflow_files(service, commit, repo, routes, run_id=RUN):
    """Inject these synthetic workflow captures via SourceSnapshot.workflow_evidence_files."""
    if service not in SERVICES:
        return {}
    if run_id not in (RUN, COMPARE):
        raise ValueError("unknown public bank analysis")
    build_id, ci_digest, deployed_digest = _build(service, commit, run_id)
    registered = [{"method": method, "path": path} for method, path in sorted(set(routes))]
    capture = {"environment": ENVIRONMENT, "deployment_version": VERSION,
               "observed_at": "2026-11-23T08:00:00Z"}
    if service == LEDGER[0]:
        from sade_code_worker.scan.library_routes import extract_registered_routes

        mappings = [{"details": {
            "handlerMethod": {"className": "bank.ledger.LedgerController"},
            "requestMappingConditions": {"methods": [r["method"]], "patterns": [r["path"]]},
        }} for r in registered]
        actuator = {"contexts": {"application": {"mappings": {
            "dispatcherServlets": {"dispatcherServlet": mappings}}}}}
        ci = {
            "schema_version": 2, "service": service, "capture": {}, "dependencies": [],
            "build": {"artifact": service, "version": VERSION, "revision": commit, "sha256": ci_digest},
            "library_candidates": [], "library_routes": [], "bytecode_complete": False,
        }
        cd = deepcopy(ci)
        cd["build"]["sha256"] = deployed_digest
        cd["capture"] = {**capture, "mappings_sha256": sha256(_canonical(actuator).encode()).hexdigest()}
        cd["registered_routes"] = extract_registered_routes(actuator)
    else:
        ci = {"schema_version": 3, "service": service, "source": {"repo": repo, "commit": commit},
              "build": {"build_id": build_id, "sha256": ci_digest, "digest_kind": "oci-manifest"}}
        cd = deepcopy(ci)
        cd["build"]["sha256"] = deployed_digest
        cd.update(capture=capture, registered_routes=registered, route_collection="complete")
        if service == PARTNER[0]:
            from sade_common.node_evidence import implementation_digest

            sources = {"index.cjs": HANDLER}
            package = {"name": PACKAGE, "version": "1.0.0", "mode": "require", "entry": "index.cjs",
                       "sha256": implementation_digest(sources)}
            ci["node_implementation"] = {"package": package, "files": sources}
            binding = {"method": PARTNER[1], "path": PARTNER[2]}
            if binding not in registered:
                raise ValueError("partner fixture must include its deployed package route")
            cd.update(node_package=package, node_registrations=[{**binding, "symbol": "readAccount"}])
            if run_id == COMPARE:
                cd.update(registered_routes=[binding], route_collection="partial")
    return {CI: _canonical(ci), CD: _canonical(cd)}


def _assessment(title, status, evidence, action, verify):
    return dict(title=title, status=status, evidence=evidence, action=action, verify=verify)


def enrich(api, run_id, reports=()):
    """Project public receipts and assessment items for a single API in the selected run."""
    result = {"deployments": [], "assessments": []}
    if run_id not in (RUN, COMPARE):
        return result
    code = api.get("sade.code") or api.get("code") or {}
    service = api.get("service") or api.get("sade.service")
    method = api.get("method") or api.get("http.request.method")
    path = api.get("path") or api.get("sade.path_template")
    key = service, method, path
    if key not in (TRANSFER, IDENTITY, PARTNER, LEDGER):
        return result
    commit = code.get("commit") or api.get("commit")
    eligible = [r for r in reports if r.get("service") == service and r.get("revision_match") == "match"
                and commit and r["build"].get("revision") == commit]
    ci = next((r for r in eligible if r.get("file") == CI), None)
    cd = next((r for r in eligible if r.get("file") == CD and r.get("capture", {}).get("environment") == ENVIRONMENT), None)
    if ci and cd:
        digest, deployed_digest = ci["build"]["sha256"], cd["build"]["sha256"]
        build_id = ci["build"].get("build_id") or f"{ci['build']['artifact']}:{ci['build']['version']}"
        is_partial = cd.get("route_collection") == "partial"
        comparison = cd.get("ci_build_match")
        matched = comparison == "match"
        registered = None
        if matched and "registered_routes" in cd:
            if {"method": method, "path": path} in cd["registered_routes"]:
                registered = True
            elif not is_partial:
                registered = False
        status = {"match": "부분 수집" if is_partial else "일치", "different": "불일치"}.get(comparison, "미확인")
        source = "Actuator mappings · 배포 JAR" if key == LEDGER else "애플리케이션 등록 목록 · OCI manifest"
        if comparison == "different":
            detail = "CI와 배포 산출물의 지문이 다릅니다. 이 분석에서 해당 빌드의 라우트 등록은 미확인입니다."
        elif not matched:
            detail = "배포 산출물을 하나의 CI 빌드에 연결할 근거가 부족합니다."
        elif key == PARTNER and registered:
            fact = next((f for f in code.get("deployment_registrations", []) if f.get("sha256") == deployed_digest
                         and f.get("environment") == ENVIRONMENT and f.get("implementation_sha256")), None)
            detail = (f"{fact['package']}@{fact['version']}의 {fact['symbol']} 등록과 구현 지문을 확인했습니다."
                      if fact else "배포에서 계좌 조회 경로를 확인했습니다. 라이브러리 구현 근거는 미확인입니다.")
            if is_partial:
                detail += " 표본에 포함되지 않은 라우트의 등록 여부는 미확인입니다."
        elif not registered:
            detail = "이 캡처로는 해당 경로의 등록을 확인할 수 없습니다."
        else:
            detail = f"{method} {path}의 등록 목록과 배포 산출물 지문이 같은 버전을 가리킵니다."
        result["deployments"].append(dict(
            service=service, commit=commit, build=build_id, environment=cd["capture"]["environment"],
            version=cd["capture"]["deployment_version"], digest=deployed_digest, ci_digest=digest, status=status,
            source=source, analysis_id=run_id, provenance="합성 배포 근거",
            observed_at=cd["capture"]["observed_at"], registered=registered,
            detail=f"합성 배포 근거 · {source}. {detail}",
        ))
    sources = api.get("sources") or api.get("sade.sources") or {}
    present = {name for name, available in sources.items() if available} if isinstance(sources, dict) else set(sources)
    if key == PARTNER:
        captured = {"code", "log", "spec"} <= {str(name).lower() for name in present}
        check = _assessment(
            "제휴 계좌 조회의 자산 등록", "충족" if captured else "판정 불가",
            "같은 서비스·메서드·경로에 Code·Spec·Log가 연결됐습니다." if captured else
            "세 수집원의 일치 여부를 확인할 자료가 부족합니다.",
            "제휴 계약이 바뀔 때 계좌 조회 명세와 배포 라우트를 함께 갱신하세요.",
            "동일 경로의 소스·공식 명세·호출 기록이 다음 분석에서도 연결되는지 확인하세요.")
    elif key == IDENTITY:
        priority = api.get("sade.priority") or {}
        if "P1_EXTERNAL_HTTP_SENSITIVE" in priority.get("matched_rules", []):
            transport = _assessment(
                "본인확인 요청의 전송 보호", "미충족",
                "같은 합성 관측에서 외부 HTTP 구간과 민감 값 전달이 함께 확인됐습니다.",
                "모바일 Gateway의 본인확인 경로에 TLS를 적용하고 평문 요청이 앱에 전달되기 전에 차단하세요.",
                "같은 경로에 가상 식별정보로 다시 요청해 HTTPS 전달과 HTTP 차단을 각각 확인하세요.")
            transport.update(analysis_id=run_id, service=service, method=method, path=path, provenance="합성 로그 점검")
            result["assessments"].append(transport)
        # A deliberately omitted security review artifact is not evidence that a review failed.
        if "spec" not in {str(name).lower() for name in present} and present:
            check = _assessment(
                "본인확인 API의 명세 등록", "미충족",
                "분석에서 확인된 본인확인 경로가 이 서비스의 데모 공식 명세에 없습니다.",
                "본인확인 경로의 인증 요구와 식별정보 필드를 명세에 등록하세요.",
                "재분석한 Inventory에서 Code와 Spec이 동일한 메서드·경로로 연결되는지 확인하세요.")
        else:
            check = _assessment(
                "식별정보 보관 기한 증빙", "판정 불가",
                "현재 분석에는 저장 기간과 파기 일자를 확인할 정책·작업 기록이 없습니다.",
                "보관 기한 정책과 만료된 식별정보의 파기 기록을 검토하세요.",
                "같은 환경·기간의 삭제 작업에서 만료 건의 처리 여부를 확인하세요.")
    elif key == TRANSFER:
        check = _assessment(
            "이체 승인과 원장 반영의 대사", "판정 불가",
            "API와 호출 경로만으로 승인 금액과 원장 반영 금액의 일치를 판단할 수 없습니다.",
            "거래 식별자로 승인 기록과 분개 기록을 대조하고 예외 처리자를 지정하세요.",
            "취소와 재시도 표본을 포함해 분개 중복·누락과 금액 차이를 확인하세요.")
    else:
        matched = bool(result["deployments"]) and result["deployments"][0]["status"] == "일치"
        status = {"일치": "충족", "불일치": "미충족"}.get(
            result["deployments"][0]["status"] if result["deployments"] else None, "판정 불가")
        check = _assessment(
            "원장 배포 JAR 일치", status,
            "CI와 배포 JAR의 SHA-256이 일치합니다." if matched else "동일한 CI·배포 JAR을 확인하지 못했습니다.",
            "승인된 JAR 지문을 배포 기록에 고정해 확인하세요.",
            "CI와 배포 양쪽에서 같은 종류의 SHA-256을 다시 비교하세요.")
    check.update(analysis_id=run_id, service=service, method=method, path=path, provenance="데모 점검")
    result["assessments"].append(check)
    return result
