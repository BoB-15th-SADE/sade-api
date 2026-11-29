# DAST 점검

인벤토리에 있는 GET API 하나를 골라, Akto 공개 점검 템플릿(MIT, `apps/backend/src/sade_backend/services/akto/`)을 실제 QA 서버에 실행합니다. 화면은 **SADE AI > DAST 점검**이고, API 상세 화면의 **DAST 점검** 버튼으로도 들어갑니다.

## 켜는 방법

`.env`에 요청을 보내도 되는 QA 주소를 적고 백엔드를 다시 시작합니다. 비어 있으면 DAST는 꺼져 있습니다. 운영 서버는 넣지 않습니다.

```
SADE_DAST_ALLOWED_ORIGINS=http://host.docker.internal:8080,http://qa-shop:8080/api
SADE_DAST_AUTHORIZATION=Bearer <QA 테스트 계정 토큰>   # 선택
```

- 주소는 `scheme://host[:port][/prefix]` 형식입니다. 목록에 정확히 있는 주소로만 보냅니다.
- `SADE_DAST_AUTHORIZATION`은 그대로 `Authorization` 헤더로 보냅니다. 저장하거나 화면에 보여 주지 않습니다.

## 한 번 실행하면 하는 일

1. 고른 API의 GET 요청을 한 번 보냅니다. 경로의 `{id}` 같은 값은 화면에서 입력합니다(한 경로 조각, 영문과 숫자와 `. _ ~ -`).
2. 고른 템플릿마다 Akto 규칙대로 판정합니다.
   - `api_selection_filters`가 첫 응답에 맞지 않으면 **해당 없음**입니다.
   - 요청을 바꾸지 않는 템플릿은 첫 응답으로 `validate`를 판정합니다.
   - `modify_url` 템플릿은 그 경로로 GET을 보내 판정합니다. `${urlVar}/x`는 API 경로 뒤에, `/x`는 호스트 루트에 붙습니다.
3. `validate`가 맞으면 **발견**, 맞지 않으면 **이상 없음**, 응답을 다 읽지 못하면 **판단 보류**입니다. 404로 끝난 경로 점검도 **이상 없음**입니다.

같은 주소는 한 실행에서 한 번만 요청합니다. 번들 템플릿 48개 중 39개를 실행할 수 있고, 나머지 9개는 이유와 함께 화면에 표시합니다(리다이렉트를 따라가거나, 헤더나 본문을 바꾸거나, 아직 구현하지 않은 연산자를 씀). 이 구분은 템플릿 이름이 아니라 YAML 내용으로 정합니다.

## 안전 제한

- GET만 보내고, 리다이렉트를 따라가지 않으며, 프록시 환경 변수를 쓰지 않습니다.
- 한 실행에 요청 200건, 60초, 요청 하나에 4초, 응답 본문 32KiB까지입니다.
- 주소마다 동시에 한 건, 1분에 6건까지 실행합니다. 같은 `request_id`로 다시 보내면 저장된 결과를 돌려줍니다.
- `ops.dast_run`에는 경로, HTTP 상태, 판정만 저장합니다. 응답 본문과 헤더, 인증 값은 저장하지 않습니다.

## 아직 하지 않는 것

- BOLA, BFLA처럼 계정이나 요청을 바꿔 보내는 점검. Akto 템플릿 중 요청을 바꾸는 것은 지금 실행 대상에서 빠집니다.
- 여러 API를 한 번에 돌리는 실행과 예약 실행.

## API

| 메서드 | 경로 | 내용 |
|---|---|---|
| GET | `/api/v1/dast/templates` | 번들 템플릿과 실행 가능 여부, 이유 |
| GET | `/api/v1/dast/origins` | 허용된 QA 주소, 인증 값 설정 여부 |
| POST | `/api/v1/dast/runs` | `api_ref`, `origin`, `path_params`, `template_ids`, `request_id`로 실행 |
| GET | `/api/v1/dast/runs?api_ref=` | 실행 기록 (최신순) |
| GET | `/api/v1/dast/runs/{id}` | 실행 하나 |

테스트: `apps/backend/tests/test_akto_dast.py`(DB 테스트는 `SADE_TEST_DATABASE_URL` 필요), `apps/frontend/src/pages/dast/DastPage.test.tsx`.
