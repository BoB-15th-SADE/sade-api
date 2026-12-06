# 7단계 의도된 변화 목록 (전환 전 확정본)

출력을 공통 IR 경로로 바꿀 때 기존 출력과 달라져도 되는 것만 적는다. 근거는 그림자 비교(5단계 `stage5`, 2026-12-06 전체 테스트 1907건과 IR 표본 11개)와 결정 번호다.

**판정 규칙**

- 전환 후 기존 출력과의 차이를 이 목록과 맞춘다. 목록에 없는 차이가 하나라도 나오면 그 언어는 전환하지 않는다(플래그를 끈 채 둔다).
- 목록에 있는데 나오지 않는 변화도 보고한다(빠진 연결 등).
- 경로(API 목록)는 바뀌지 않는다. 4단계 그림자 비교에서 Express·NestJS·Spring 모두 차이 0이고, 6단계 다섯 프레임워크는 분석기 값을 옮겨 적는다.
- 채우지 못한 개인정보 sink(`not_filled`: 주소 모름, 대상 모호)는 기존 값을 그대로 둔다. 출력 변화 없음.

## Node.js (Express·NestJS, 1순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| N1 | 없는 연결 제거: Compose 밖 호출자 | link_rules_shop `batch/src/app.js:7` GET | 서비스 members `/members/{id}` → 주소만(host members), 사유 "호출자 배포 정보 없음; 같은 이름 서비스: members" | 결정 2 (경우 5) |
| N2 | 없는 연결 제거: OTel 이름·다른 네트워크 | link_rules_shop `reports/src/app.js:7` GET | 서비스 order-svc `/orders/{id}` → 주소만(host orders) | 결정 1 (OTEL_SERVICE_NAME은 주소가 아님) |
| N3 | 같은 이름 후보가 여럿이면 연결하지 않음 | link_rules_shop `catalog/src/app.js:9` GET, `test_two_node_services_sharing_a_name_take_their_own_logs` | 주소(host shop-api) → 모호(ambiguous, 연결 없음) | 결정 1, link_rules_shop 정답 |
| N4 | 개인정보 sink 대상을 서비스 이름으로 | `test_a_node_sink_to_a_php_service_takes_the_linked_service_name` (`bff/src/app.js:15`) | target billing(Compose 키) → billing-api(연결된 서비스 이름) | 결정 3 |

- 기존에 버려지던 Node 호출: 없음.
- 변화 없음으로 확인: nodemailer 메일 sink(`test_mail_sent_with_nodemailer_is_an_outbound_flow`)는 HTTP Call 사실이 없어 기존 값 그대로.
- 전환 때 고칠 기존 고정값: link_rules_shop 스냅샷(출력 고정값). 다른 테스트가 깨지면 이 목록의 항목인지 먼저 확인한다.

## Spring (2순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| S1 | 기존에 버려지던 호출이 새로 나옴 | spring_shop `OrderController.java:25` POST | 없음 → 주소만(host pay.example.com), 개인정보 흐름(cardNumber)도 함께 | 버그 후보 1 |
| S2 | 기존에 버려지던 호출이 새로 나옴 | polyglot_shop `MemberController.java:17` GET | 없음 → 서비스 bff `/api/carts/{id}` | 버그 후보 1, 정답과 같음 |
| S3 | S2와 같은 호출, Node 분석이 실패한 스캔 | `test_node_failure_keeps_spring_and_php_results` | 없음 → 주소만(host bff) | 버그 후보 1 (bff 서비스가 없으므로 주소) |
| S4 | 없는 연결 제거: 다른 네트워크 | link_rules_shop `MemberController.java:23` GET | 서비스 order-svc `/orders/{id}` → 주소만(host order-svc) | 결정 1 (경우 2) |
| S5 | 개인정보 sink 대상 경로를 서비스 기준으로 | spring_shop `OrderController.java:24` register | member-service `/member/api/members` → member-service `/api/members` | 결정 3 |

- 전환 때 고칠 기존 고정값: `test_known_misses.py`의 버그 후보 1 xfail(strict) 3개가 통과로 바뀐다 → 표시 제거. spring_shop·polyglot_shop·link_rules_shop 스냅샷.

**목록 밖 차이 (Spring 전환을 막음, 고치지 않고 보고)**

그림자 5단계에서만 보이고 4단계 비교에는 잡히지 않는다(4단계는 Spring 연결 대상을 기존 연결기의 선택에서 가져온다). 새 계산기가 기존 테스트가 고정한 동작과 다르다.

| # | 테스트 | 기존 (테스트가 고정) | 새 계산기 | 사유 문구 |
|---|---|---|---|---|
| X1 | `test_feign_annotation_url_resolves_default_and_compose_override` (Compose 값 없음) | `${TARGET_URL:http://router:8765}`의 기본값 → router | OpenFeign `name=`으로 target-service `/item` | "TARGET_URL has no single value" |
| X2 | `test_feign_unresolved_declared_url_does_not_fall_back_to_name` (둘 다) | 선언된 URL을 못 풀면 연결하지 않음(EDGE_UNRESOLVED) | OpenFeign `name=`으로 target-service `/item` | "…target-service.url has no single value" |

원인 후보: (1) Spring 자리표시자의 소스 기본값이 값 계산기에서 값이 되지 않는다. (2) 호출하는 쪽 규칙(`CALLER_RULES["spring"]`)이 "URL에 호스트가 없을 때"뿐 아니라 "URL을 못 풀었을 때"도 `name=`으로 간다. Spring 전환 전에 고치거나, 기존 동작을 바꿀지 결정이 필요하다.

## PHP (Laravel·Symfony·Slim, 3순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| P1 | 없는 연결 제거: Compose 밖 호출자 | `test_a_service_is_also_found_by_its_name_without_compose` (`orders/routes/api.php:4`·`5`·`6`) | 서비스 inventory(`/items/{id}` 또는 API 없음) → 주소만(host inventory), 사유 "호출자 배포 정보 없음; 같은 이름 서비스: inventory" | 결정 2 |

- 기존에 버려지던 PHP 호출: 없음.
- 개인정보 sink: 바뀌는 것 없음. laravel_shop `OrderController.php:19`는 주소를 몰라 채우지 못함(기존과 같음), symfony_shop·polyglot(PHP→bff, 테스트)은 기존과 같음.
- 전환 때 고칠 기존 고정값: `test_a_service_is_also_found_by_its_name_without_compose`는 이름만으로 연결된다고 고정한다 → 결정 2에 맞게 기대값을 바꾼다(테스트 이름도).

## 언어를 걸치는 것

- polyglot_shop: Spring→Node(S2), Node→PHP(변화 없음, sink 1건 그대로). PHP→Node 호출은 테스트로만 있고 변화 없음.
- 이슈 문구: 매칭 실패 문구(결정 7)는 이미 출력에 반영돼 있다. 전환으로 새 이슈 코드는 만들지 않는다. 연결하지 않은 호출은 기존의 "주소만" 호출과 같은 형태(`http_endpoint` 노드)로 나오고, 모호한 호출은 기존 `SERVICE_TARGET_AMBIGUOUS`를 쓴다.
