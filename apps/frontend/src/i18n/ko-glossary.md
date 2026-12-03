# 한국어 용어집 (Policy 탭과 Overview)

`ko.extra.json`에 번역을 더할 때 이 표를 따릅니다. 같은 영어는 화면 어디에서나 같은 한국어로 옮깁니다.

## 영어 그대로 두는 것

- 페이지 제목: Overview, Policy, Data Types, Access Scope, Policies, Score 등. 사이드바 메뉴는 `layout/nav.ts`의 한국어 명칭을 사용합니다.
- 표의 열 머리: Severity, Category, Module, Status, OWASP, Policy, Data Type, Actions 등
- 심각도 값: Critical, High, Medium, Low, Info
- 정책 분류 7개: Authentication & Access, Sensitive Data Exposure, Inventory Management, Exposed Admin / Debug / Config, Security Headers & Cookies, Rate Limiting & Availability, Data Egress
- 범위 값: Public, Partner, Internal
- 배지: Ready, Needs data, Unsupported, Sample data
- 기술 용어: API, YAML, OWASP, CIDR, CORS, JWT, HSTS, X-Forwarded-For, Akto

## Score 화면 예외

Score(옛 Findings) 화면은 열 머리, 심각도, 상태, 분류(카테고리) 값까지 한국어로 씁니다. 공유 사전은 그대로 두고
`src/pages/policy/score-words.ts`의 `SCORE_KO`가 화면 안에서 먼저 쓰입니다(`LangScope`). 분류 이름은 백엔드
`policy_catalog.ko.yaml`의 categories와 같습니다.

| 영어 | 한국어 |
| --- | --- |
| Severity / Module / Status / Policy | 심각도 / 분류 / 상태 / 정책 |
| Detection Time / Triggered On / Response Codes | 탐지 시각 / 탐지 대상 / 응답 코드 |
| Critical / High / Medium / Low / Info | 심각 / 높음 / 중간 / 낮음 / 정보 |
| Open / Acknowledged / Resolved | 열림 / 확인됨 / 해결됨 |
| What Happened / Why That's a Problem / What You Should Do | 탐지 내용 / 문제가 되는 이유 / 조치 방법 |


| 영어 | 한국어 | 메모 |
| --- | --- | --- |
| finding | 탐지 결과 | 열 머리와 메뉴에서는 Findings |
| policy | 정책 | |
| rule | 규칙 | |
| data type | 데이터 유형 | |
| range (CIDR) | 대역 | |
| evidence | 근거 | |
| scope | 범위 | 값(Public 등)은 영어 |
| test (button) | 테스트 | 샘플 테스트, 주소 판정 테스트 |
| validate | 문법 검사 | YAML 검사 |
| revert | 되돌리기 | Policy 화면 전용 키 Revert |
| restore original | 원본으로 되돌리기 | |
| run now | 지금 실행 | |
| save / saved | 저장 / 저장했습니다 | |
| unsaved changes | 저장하지 않은 변경 | |
| closed automatically | 자동 종료 | Finding이 대상 삭제나 미탐지로 닫힘 |
| off by default | 기본 꺼짐 | 근거가 약해 처음에 꺼져 있는 정책 |
| not checked by SADE | 점검 대상 아님 | 연결된 정책이 없는 OWASP 항목 |
| recalculate | 다시 계산 | 저장 뒤 결과를 새 규칙이나 범위로 다시 만듦 |
| applied / applying | 적용됨 / 적용 중 | 엔진별 규칙 적용 상태 |
| built-in rules only | 기본 규칙만 사용 | 저장 규칙을 아직 읽지 않는 엔진 |
| reopened | 다시 열림 | |
| known path pattern | 알려진 경로 패턴 | "서명 경로"라고 쓰지 않음 |
| sample | 샘플 | |
| page / rows per page | 페이지 / 페이지당 행 수 | |

## 문장 규칙

- 설명문은 "~합니다" 체로 씁니다.
- 이름, 버튼, 열 머리는 짧은 명사형으로 씁니다.
- "~하세요"는 사용자가 해야 할 일에만 씁니다.
- 가운뎃점과 en dash는 쓰지 않습니다(`screen-text.test.ts`가 막습니다). 범위는 하이픈(1-10)이나 "에서 ~까지"로 씁니다.
- 숫자 비율은 "사용 중 5 / 전체 6"처럼 씁니다.
