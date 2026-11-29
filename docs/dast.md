# DAST 점검

인벤토리의 API에 Akto 공개 점검 템플릿(MIT, `apps/backend/src/sade_backend/services/akto/`)과 SADE 코드 기반 점검을 QA 서버로 실행합니다.

## 쓰는 방법

1. **인벤토리**에서 API를 체크하고 **점검 실행**을 누릅니다. 아무것도 체크하지 않으면 지금 필터에 걸린 API 전체가 대상입니다. 오른쪽 아래 빨간 버튼과 API 상세의 **점검 실행**도 같은 창을 엽니다.
2. **점검 설정** 창에서 카테고리와 점검 항목, 대상 QA 주소를 고르고 **지금 한 번 실행**을 누릅니다.
3. 아래 알림의 **결과 보기**나 **SADE AI > 점검 결과**에서 진행 상황과 발견 항목을 봅니다.

## 켜는 방법

`.env`에 QA 주소를 적고 백엔드를 다시 시작합니다. 운영 서버는 넣지 않습니다.

```
SADE_DAST_TARGETS=api.shop.com=http://qa-shop:8080,*=http://qa:8080   # API 호스트별 QA 주소, *는 호스트를 모르는 API
SADE_DAST_ALLOWED_ORIGINS=http://qa-other:8080                       # 점검 설정 창에서 직접 고를 수 있는 주소 (선택)
SADE_DAST_AUTHORIZATION=Bearer <QA 테스트 계정 토큰>                  # 선택. 저장하거나 화면에 보여 주지 않습니다
```

대상을 **API 호스트 기준**으로 두면 고른 API들의 호스트 중 가장 많은 쪽의 QA 주소로 보냅니다.

## 한 번 실행하면 하는 일

DAST는 GET만 보냅니다. 다른 메서드의 API는 건너뛴 수로 셉니다. 우선순위 P1부터 차례로 점검합니다.

- **한 번만:** 정해진 경로를 요청하는 템플릿(`host`)과 경로 뒤에 붙여 요청하는 템플릿(`api_probe`)은 QA 주소 루트에서 한 번만 보냅니다. 서버에 남은 파일은 어느 경로 아래에서도 같게 응답하기 때문입니다.
- **API마다:** API의 GET을 한 번 보내 응답 템플릿(`passive`)으로 판정합니다.
- **코드 기반 점검 (SADE):**
  - `SADE_CODE_AUTH`: 코드나 명세가 로그인 필요라고 한 API에 인증 없이 GET을 보냅니다. 2xx면 발견, 401, 403, 리다이렉트면 통과입니다.
  - `SADE_CODE_ANON_SENSITIVE`: 로그인 없이 열린 API의 2xx 응답에 코드가 민감하다고 표시한 응답 필드가 있으면 발견입니다. 필드 이름만 비교하고 값은 남기지 않습니다.
- 경로 파라미터는 코드의 타입으로 테스트 값을 정합니다(숫자와 모르는 타입은 `1`, 불리언은 `true`).

실행 가능 여부는 템플릿 이름이 아니라 YAML 내용으로 정합니다. 번들 48개 중 39개와 코드 점검 2개를 고를 수 있습니다.

## 안전 제한

- GET만 보내고, 리다이렉트를 따라가지 않으며, 프록시 환경 변수를 쓰지 않습니다.
- 한 실행에 API 2,000개, 요청 2,000건, 15분, 초당 10건, 요청 하나에 4초, 응답 본문 32KiB까지입니다. 한도에 걸리면 남은 API는 미실행으로 셉니다.
- QA 주소마다 동시에 한 실행만 돌립니다.
- `ops.dast_campaign`에는 경로, HTTP 상태, 판정, 필드 이름만 저장합니다. 응답 본문, 헤더, 인증 값은 저장하지 않습니다.

## 아직 하지 않는 것

- BOLA, BFLA처럼 계정이나 요청을 바꿔 보내는 점검
- 예약 실행

## API

| 메서드 | 경로 | 내용 |
|---|---|---|
| GET | `/api/v1/dast/checks` | 고를 수 있는 점검 항목 |
| GET | `/api/v1/dast/origins` | 고를 수 있는 QA 주소, 인증 값 설정 여부 |
| POST | `/api/v1/dast/tests` | `name`, `check_ids`, `api_refs` 또는 `filters`, `origin`으로 실행 시작 (202) |
| GET | `/api/v1/dast/tests` | 실행 목록과 발견 총수 |
| GET | `/api/v1/dast/tests/{id}` | 실행 하나의 진행 상황과 발견 항목 |

API 하나를 직접 실행하는 `/api/v1/dast/runs`도 남아 있습니다.

테스트: `apps/backend/tests/test_dast_batch.py`(DB 테스트는 `SADE_TEST_DATABASE_URL` 필요), `apps/frontend/src/pages/dast/TestRun.test.tsx`.
