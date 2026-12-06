# 정답 수정 기록

정답은 스캐너 결과를 보기 전에 원본 코드만 읽고 작성한다. 결과를 본 뒤 고친 것은 모두 여기에 남긴다.
여기 적힌 예외는 개발용 표본(`"sample": "development"`)에만 적용한다. 판정용 표본에는 적용하지 않는다.

## 2026-12-06 spring_shop.json (개발용, 1단계 보고 후 승인받아 수정)

| 수정 | 이유 |
|---|---|
| `/error`(Boot `BasicErrorController`)와 `/logout`(Security `LogoutFilter`) 4개를 두 서비스에 추가 | 프레임워크가 등록하는 실제 API인데 처음 작성할 때 빠뜨렸다. 위치는 그 API를 들여오는 의존성 줄(`pom.xml` 3행 web, 4행 security). 인증은 원본 코드로 판단했다: `/error`는 각 서비스의 `anyRequest()` 규칙을 따르고, `/logout`은 `LogoutFilter`가 인가 필터보다 먼저 처리하므로 anonymous |
| `@Profile("dev")` API(`/member/debug/members`)의 `active: false` 제거 | 스캐너는 활성 프로필을 확정할 수 없으면 API를 목록에 남기고 `API_CONDITIONAL` 이슈를 단다. 이 정책에 맞춰 정답을 바꿨다 |
| Spring 라우트에 `line_range` 추가 | 어노테이션 첫 줄부터 메서드 선언 줄까지를 같은 위치로 인정한다. `line`은 처음 쓴 값 그대로 둔다. 판정은 `ir_baseline_harness._same_location` |

바꾸지 않은 것:

- context-path(`/member`)를 붙인 전체 요청 경로는 그대로 둔다. 인벤토리는 서비스 기준 경로(`/api/members`)를 내고, 전체 요청 경로는 4단계 공통 계산기가 따로 계산해 서비스 연결과 개인정보 sink 대상에 쓴다. 그때 이 정답과 대조한다.
- `OrderController.java:25`의 RestTemplate 호출과 cardNumber 흐름은 스캐너가 놓치는 것이 맞다(기존 버그 후보 1). 정답은 그대로 두고 `test_known_misses.py`의 xfail로 남긴다.

## 2026-12-06 polyglot_shop.json 새로 작성 (개발용, 3단계 전)

PHP 편입 뒤의 결과를 보기 전에 원본 코드만 읽고 썼다. 1단계에서 이 표본의 Spring·Node.js 부분 출력은 이미 봤으므로, 3단계 판단에서 새 정보는 PHP 라우트와 언어 간 연결뿐이다.
같은 때 비교 규칙도 고쳤다: 정답이 서비스 연결인데 스캐너가 같은 호스트의 일반 엔드포인트(http_endpoint)를 가리키면 이제 차이로 센다. 예전에는 이름만 비교해 맞음으로 쳤다. express_shop·spring_shop 차이 목록은 그대로다.

## 2026-12-06 polyglot_shop 표본 보완 (개발용, 3·4단계 보고 후 결정)

| 수정 | 이유 |
|---|---|
| `member-service/src/main/java/poly/member/MemberApplication.java`(`@SpringBootApplication`) 추가 | member-service는 실행 가능한 Spring Boot 앱으로 쓴 표본인데 메인 클래스를 빠뜨렸다. 스캐너는 메인 클래스가 있는 모듈에만 Boot 라이브러리 API(`/error` 등)를 만든다. 그래서 정답에 있는 `/error`가 나오지 않았다(버그 후보 8). 결과를 본 뒤 고친 것이라 여기 남긴다 |
| 정답 파일(`polyglot_shop.json`)은 바꾸지 않음 | 처음부터 `/error`(pom.xml 2행, anonymous)를 적어 두었다. 바뀐 것은 표본 코드뿐이다 |

기준값 재기록(`snapshots/polyglot_shop.json`, `metrics.json`, `answer_diffs.json`):

- 라우트 5 → 6 (member-service `GET /error`, none_declared)
- 이슈 `RESPONSE_HEADERS_UNRESOLVED` +1, `TYPE_UNRESOLVED` +1. `/error` 라이브러리 API에 붙는 이슈로, spring_shop의 `/error`와 같다
- 차이 목록: `route missing: member-service GET /error`가 빠지고 `route auth: member-service GET /error answer=anonymous scanner=none_declared`가 생겼다. 다른 라우트와 같은 종류의 표기 차이다(security가 없는 서비스는 none_declared)

## 2026-12-06 name_clash_shop.json 새로 작성 (개발용, 결정 8 전)

PHP 서비스 이름 충돌(버그 후보 7)을 담은 표본이다. 스캐너 결과를 보기 전에 원본 코드만 읽고 썼다.
서비스 이름은 결정 8의 규칙대로 적었다: 다른 언어 서비스가 이미 쓰는 이름이면 그 프로젝트의 폴더 경로(`legacy-orders`, `cart-api`).
처음 기록한 기준값은 결정 8을 반영하기 전 출력이다. 차이 목록의 `route missing`·`route extra`와 `call target`(SERVICE_TARGET_AMBIGUOUS)이 이 버그다.

## 2026-12-06 link_rules_shop.json 새로 작성 (개발용, 결정 6 비교용)

공통 연결 규칙(Spring 방식: 호출자의 Compose 네트워크 / Node 방식: 스캔 전체의 이름)이 갈리는 다섯 경우를 담은 표본이다.
원본 코드와 Docker Compose 이름 해석 규칙(같은 네트워크의 서비스 키와 별칭만 찾을 수 있다)만 보고 썼다.
경우 5(Compose 밖 호출자)는 배포를 알 수 없어 판단 보류로 표시했다.

| 수정 | 이유 |
|---|---|
| Node 호출 3건의 줄 번호 8·10·8 → 7·9·7 | 결과를 보고 다시 세어 보니 처음에 줄을 잘못 셌다(호출은 각 핸들러의 첫 줄). 대상은 바꾸지 않았다 |

## 2026-12-06 결정 6 반영: 서비스 기준 경로, 경우 5 확정, 정답 비교 규칙 (개발용, 5단계 보고 후 결정)

| 수정 | 이유 |
|---|---|
| spring_shop.json의 경로 9곳 `/member/...` → 서비스 기준 경로(`/api/members/{id}`, `/api/members`, `/debug/members`, `/error`, `/logout`). 라우트 5개, 호출 target 2개, 개인정보 entry_api·target 2개 | 결정 6-3: target_api와 개인정보 sink 대상은 Inventory 행을 가리키는 값이므로 "서비스 이름 + 서비스 기준 경로"로 쓴다. 매칭은 계속 전체 요청 경로(context-path 포함)로 한다. context-path는 각 라우트의 `conditions`(`server.servlet.context-path=/member`)와 호출의 `url`에 그대로 남겼다. 1단계 기록("전체 요청 경로는 그대로 둔다")을 이 결정으로 바꾼다 |
| link_rules_shop.json 경우 5를 판단 보류 → 확정 | 결정 6-2: Compose 밖 호출자는 연결하지 않고 주소만 남긴다. 사유는 "호출자 배포 정보 없음"과 같은 이름의 서비스(members). 대상(`external_host: members`)은 처음 쓴 그대로다 |
| 비교 규칙: 정답이 주소만(`external_host`)인데 스캐너가 같은 이름의 서비스로 연결하면 차이로 센다 | 이전에는 이름만 비교해 "서비스 연결"과 "주소만"을 구분하지 못했다. 고친 뒤 link_rules_shop의 갈린 세 곳(경우 2·4·5)이 차이 목록에 잡힌다 |

차이 목록(`answer_diffs.json`) 변화:

- spring_shop: `route missing`/`route extra` 10줄과 `call target_api` 2줄이 빠졌다(같은 API를 다른 표기로 적었던 것).
- spring_shop: 새로 2줄 생겼다.
  - `route auth: member-service POST /logout`: 경로 표기가 달라 `route missing`에 가려져 있던 기존 차이다. order-service `/logout`과 같은 종류.
  - `privacy target path: ... answer=POST /api/members scanner=POST /member/api/members`: 지금 출력의 sink는 전체 요청 경로를 쓴다. 7단계 전환 때 바뀌는 의도된 차이다(5단계 그림자의 sink 후처리는 이미 `/api/members`를 낸다).
- link_rules_shop: `call target` 1줄 → 3줄. 경우 2(`MemberController.java:23`), 4(`reports/src/app.js:7`), 5(`batch/src/app.js:7`).
