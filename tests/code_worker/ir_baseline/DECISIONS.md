# 공통 IR 리팩터링 결정 사항 (4단계 이후 요구사항)

| 날짜 | 결정 | 적용 단계 |
|---|---|---|
| 2026-12-06 | context-path는 IR에 별도 Mount 사실로 기록한다. 경로 계산기는 서비스 기준 경로(인벤토리 출력용, 출력 계약 그대로)와 전체 요청 경로(서비스 연결과 개인정보 sink 대상용)를 둘 다 계산한다. 버그 후보 2를 이 방식으로 해소한다 | 4~5 |
| 2026-12-06 | URL을 풀지 못한 호출도 버리지 않고 Call 사실(partial + 사유)로 남긴다 (버그 후보 1) | 4 |
| 2026-12-06 | 인증 보존: unknown 또는 none_declared에서 anonymous로 바뀐 사례 0건 | 전 단계 |
| 2026-12-06 | 파서 보조 함수(Java·Kotlin tree-sitter 헬퍼)는 중립 위치로 옮기지 않는다. `test_common_stage_imports.py` 허용 목록 유지 | — |
| 2026-12-06 | `routing/gateway_routes.py`와 `api_provenance.py`에서 Java·Kotlin 설정을 읽는 부분은 Spring 어댑터 쪽으로 옮기고, 공통 쪽은 Mount·Route 사실만 받는다 | 4 |
| 2026-12-06 | PHP가 빌려 쓰는 `person_type`은 그대로, `jdbc_access`는 DB 공용 모듈 이동 후보로만 기록 (KNOWN_ISSUES.md) | — |
| 2026-12-06 | API 매칭의 "Spring MVC mapping" 문구는 프레임워크별 정책 쪽으로 옮긴다. 이유 코드(기계가 읽는 값)는 바꾸지 않고 사람이 읽는 문구만 프레임워크에 맞게 바꾸며, 차이 목록에 "의도된 변화"로 적는다. docs/contracts가 문구를 고정하면 바꾸지 않고 보고한다 | 4 |

## 2026-12-06 Koa (결정 5)

이번에는 추가하지 않는다. 공통 계산기 재사용은 NestJS로 확인했다(정책 한 행, 계산기 수정 없음).
새 경로로 전환한 뒤 "새 경로로만 추가하는 첫 프레임워크" 후보로 둔다. 기존 스캐너는 Koa를 지원하지 않아(FRAMEWORK_UNSUPPORTED) 비교 대상이 없기 때문이다.
