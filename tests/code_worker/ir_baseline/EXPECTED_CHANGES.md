# 7단계 의도된 변화 목록 (전환 전 확정본)

출력을 공통 IR 경로로 바꿀 때 기존 출력과 달라져도 되는 것만 적는다. 근거는 그림자 비교(5단계 `stage5`, 2026-12-06 전체 테스트 1907건과 IR 표본 11개)와 결정 번호다.

**판정 규칙**

- 전환 후 기존 출력과의 차이를 이 목록과 맞춘다. 목록에 없는 차이가 하나라도 나오면 그 언어는 전환하지 않는다(플래그를 끈 채 둔다).
- 목록에 있는데 나오지 않는 변화도 보고한다(빠진 연결 등).
- 경로(API 목록)는 바뀌지 않는다. 4단계 그림자 비교에서 Express·NestJS·Spring 모두 차이 0이고, 6단계 다섯 프레임워크는 분석기 값을 옮겨 적는다.
- 채우지 못한 개인정보 sink(`not_filled`: 주소 모름, 대상 모호)는 기존 값을 그대로 둔다. 출력 변화 없음.

**전환 구현 뒤 확정한 것 (2026-12-06, 전환 코드 `ir/output.py`를 쓰고 개발용 표본으로 돌려 본 뒤)**

- ~~연결하지 않은 이유(사유)는 출력에 넣지 않는다.~~ 7단계 검토(2026-12-06)에서 바꿨다: Compose 밖 호출자의 사유는 `SERVICE_TARGET_UNVERIFIED` 이슈로 출력에 남는다(아래). 다른 사유는 그림자 보고(`stage5.links[].reasons`)에만 있다.
- 개인정보 sink 변화는 Flow의 `privacy_flows`와 Inventory API 행의 `privacy_taint.findings` 두 곳에 같이 나타난다(같은 sink를 두 곳에서 보여 준다).
- ~~S1~S3(기존 경로가 버리던 호출)은 이번 전환에서 나오지 않는다.~~ 7단계 검토(2026-12-06)에서 바꿨다: Spring 분석기가 그 호출을 버릴 때 알고 있던 시작 API(`entry_api`)와 내부 호출 경로(`via`)를 Call 사실에 같이 남기고, 전환 출력이 호출자 서비스 노드에서 시작하는 edge를 새로 만든다(전환 보고 `added`). 목적지를 모르면 `HTTP_CLIENT_UNRESOLVED`(기존 코드)와 함께 `to=null`로 남는다.
- 7단계 검토 결정 2(2026-12-06): Compose 밖 호출자처럼 같은 이름 서비스를 연결하지 않은 주소만 호출(N1, P1)은 그 사유를 출력에 남긴다. 이슈 `SERVICE_TARGET_UNVERIFIED`(새 코드, 계약 형식은 그대로: code·at·detail), detail은 그림자 보고의 사유 그대로 "the caller has no deployment information (not in Compose); services of that name: <후보>".
- 주소 노드 id는 기존 분석기 형식 `http_<호출자 폴더>_<scheme>_<host>_<port>`를 쓴다(폴더마다 노드 하나, 폴더를 넘어 합치지 않음). 한때 쓴 `http_ir_…`은 바깥에서 기대는 곳은 없었지만 여러 폴더의 같은 주소를 한 노드로 합쳐 `dependency_count`가 달라질 수 있어 되돌렸다.
- 이름·API 일치 연결의 `resolution`(6b9c47b, 2026-12-06): **출력 변화 아님.** 기존 경로도 `basis`가 `service_name`·`api_match`이면 `candidate`로 썼다(Spring 분석기 `_link_http_services`; Node·PHP `linking.py`는 `configured_address`만 쓴다. 이름·API 일치 규칙은 `policy.CALLER_RULES`에서 Spring에만 있다). 전환 출력이 고쳐 쓴 연결선에 `resolved`를 적던 것을 기존과 같게 맞춘 수정이며, 이 수정은 PR 1 브랜치(`refactor/code-worker-common-ir`)에 들어 있다. 표본에서 후보 연결은 판정용 piggymetrics의 Feign 이름 호출 2건뿐이고 전환 전후 같다.

## Node.js (Express·NestJS, 1순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| N1 | 없는 연결 제거: Compose 밖 호출자 | link_rules_shop `batch/src/app.js:7` GET | 서비스 members `/members/{id}` → 주소만(host members) + `SERVICE_TARGET_UNVERIFIED` 사유(호출자 배포 정보 없음; 같은 이름 서비스: members) | 결정 2 (경우 5) |
| N2 | 없는 연결 제거: OTel 이름·다른 네트워크 | link_rules_shop `reports/src/app.js:7` GET | 서비스 order-svc `/orders/{id}` → 주소만(host orders) | 결정 1 (OTEL_SERVICE_NAME은 주소가 아님) |
| N3 | 같은 이름 후보가 여럿이면 연결하지 않음 | link_rules_shop `catalog/src/app.js:9` GET, `test_two_node_services_sharing_a_name_take_their_own_logs` | 주소(host shop-api) → 모호(ambiguous, 연결 없음) | 결정 1, link_rules_shop 정답 |
| N4 | 개인정보 sink 대상을 서비스 이름으로 | `test_a_node_sink_to_a_php_service_takes_the_linked_service_name` (`bff/src/app.js:15`) | target billing(Compose 키) → billing-api(연결된 서비스 이름) | 결정 3 |

- 기존에 버려지던 Node 호출: 없음.
- 기본값 전환(2026-12-06): 판정용 표본 8개에서 출력 차이 0, 정답 대비 새 차이 0. 개발용 표본에서 바뀐 것은 N1~N3과 그에 따른 스캔 상태(이슈가 생겨 `completed` → `partial`, 기존 규칙)뿐.
- 변화 없음으로 확인: nodemailer 메일 sink(`test_mail_sent_with_nodemailer_is_an_outbound_flow`)는 HTTP Call 사실이 없어 기존 값 그대로.
- 전환 때 고칠 기존 고정값: link_rules_shop 스냅샷(출력 고정값). 다른 테스트가 깨지면 이 목록의 항목인지 먼저 확인한다.

## Spring (2순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| S1 | 기존에 버려지던 호출이 새로 나옴 | spring_shop `OrderController.java:25` POST | 없음 → 주소만(host pay.example.com). 개인정보 흐름(cardNumber)은 개인정보 추적을 바꾸지 않으므로 나오지 않는다 | 버그 후보 1 (이번 전환에서는 나오지 않음, 위 참고) |
| S2 | 기존에 버려지던 호출이 새로 나옴 | polyglot_shop `MemberController.java:17` GET | 없음 → 서비스 bff `/api/carts/{id}` | 버그 후보 1, 정답과 같음 (이번 전환에서는 나오지 않음) |
| S3 | S2와 같은 호출, Node 분석이 실패한 스캔 | `test_node_failure_keeps_spring_and_php_results` | 없음 → 주소만(host bff) | 버그 후보 1 (이번 전환에서는 나오지 않음) |
| S4 | 없는 연결 제거: 다른 네트워크 | link_rules_shop `MemberController.java:23` GET | 서비스 order-svc `/orders/{id}` → 주소만(host order-svc) | 결정 1 (경우 2) |
| S5 | 개인정보 sink 대상 경로를 서비스 기준으로 | spring_shop `OrderController.java:24` register | member-service `/member/api/members` → member-service `/api/members` | 결정 3 |

- 전환 때 고칠 기존 고정값: `test_known_misses.py`의 버그 후보 1 xfail(strict) 3개가 통과로 바뀐다 → 표시 제거. spring_shop·polyglot_shop·link_rules_shop 스냅샷.
- 기본값 전환(2026-12-06): 판정용 표본 8개에서 출력 차이 0, 정답 대비 새 차이 0. 개발용 표본에서 바뀐 것은 S4(link_rules_shop)·S5(spring_shop)뿐. S1~S3을 만들지 않으므로 `test_known_misses.py` xfail 3개와 polyglot_shop 스냅샷은 그대로다.
- 7단계 검토 뒤(2026-12-06): S1(spring_shop)·S2(polyglot_shop)·S3 edge가 나온다. `test_known_misses.py`의 호출 xfail 2개를 지웠고(통과), cardNumber 개인정보 흐름 xfail 1개는 남는다. 정답 대비 "call missing" 2건이 없어졌다. `test_php_in_merged_scan.py`의 호출 목록에 S2가 더해졌다.

**목록 밖 차이 X1·X2: 해결됨 (2026-12-06, 새 경로를 고침)**

두 건 모두 기존 출력이 맞고 새 경로가 틀렸다(Spring은 `url=`이 있으면 그 URL로 보내고, 값이 없으면 `name=` 로드밸런싱으로 넘어가지 않는다). 개발용 테스트로만 고쳤다(`test_an_openfeign_declared_url_links_as_the_existing_output`).

| # | 테스트 | 원인 | 고친 것 |
|---|---|---|---|
| X1 | `test_feign_annotation_url_resolves_default_and_compose_override` (Compose 값 없음) | Spring 어댑터가 선언되지 않은 키(`TARGET_URL`)도 값 None으로 Config에 넣어, 값 계산기가 "선언됐지만 값이 하나로 정해지지 않음"으로 보고 소스 기본값을 쓰지 않았다 | 기존 분석기가 선언된 키로 본 경우에만 Config를 남긴다(`spring_boot/ir_facts.py` `_resolve_feign`). 이제 기본값 router(partial) |
| X2 | `test_feign_unresolved_declared_url_does_not_fall_back_to_name` (둘 다) | 호출하는 쪽 규칙의 "주소를 읽는 설정 키" 읽기가 URL 조각의 아무 ConfigRef나 썼다. OpenFeign url 자리표시자(`target-service.url`, `TARGET_URL`)의 단어가 서비스 이름과 겹쳐 연결됐다 | 기존 분석기처럼 주소를 읽은 속성(`@Value` 등, `Call.property_key`)만 쓴다(`ir/links.py` `_property_key`). OpenFeign url은 해당 없음 |

고친 뒤 그림자 전체 테스트에서 Spring 호출자의 5단계 연결 차이는 S1·S2·S3·S4 네 건뿐이다(S5는 sink).

## PHP (Laravel·Symfony·Slim, 3순위)

| # | 변화 | 표본·테스트 | 기존 → 전환 후 | 근거 |
|---|---|---|---|---|
| P1 | 없는 연결 제거: Compose 밖 호출자 | `test_a_caller_outside_compose_keeps_only_the_address` (전환 전 이름 `test_a_service_is_also_found_by_its_name_without_compose`, `orders/routes/api.php:4`·`5`·`6`) | 서비스 inventory(`/items/{id}` 또는 API 없음) → 주소만(host inventory) + `SERVICE_TARGET_UNVERIFIED` 사유(후보 inventory) | 결정 2 |

- 기존에 버려지던 PHP 호출: 없음.
- 개인정보 sink: 바뀌는 것 없음. laravel_shop `OrderController.php:19`는 주소를 몰라 채우지 못함(기존과 같음), symfony_shop·polyglot(PHP→bff, 테스트)은 기존과 같음.
- 전환 때 고칠 기존 고정값: `test_a_service_is_also_found_by_its_name_without_compose`는 이름만으로 연결된다고 고정한다 → 결정 2에 맞게 기대값을 바꾼다(테스트 이름도).
- 기본값 전환(2026-12-06): 판정용 표본 8개와 개발용 표본에서 출력 차이 0. 바뀐 것은 P1 테스트 하나다. 전환 때 확인한 딸린 변화: `api.php:5` POST `/nowhere`는 기존에 서비스 inventory로 연결되며 `TARGET_API_UNRESOLVED` 이슈가 붙었는데, 주소만 남는 호출은 기존의 다른 주소만 호출처럼 대상 API를 찾지 않으므로 이 이슈가 없어지고 스캔 상태가 `partial` → `completed`가 된다. golden 다이제스트는 새 이름으로 다시 기록했고, 플래그를 끈 두 번째 스캔의 다이제스트는 전환 전 값과 같다.

## 언어를 걸치는 것

- polyglot_shop: Spring→Node(S2), Node→PHP(변화 없음, sink 1건 그대로). PHP→Node 호출은 테스트로만 있고 변화 없음.
- 이슈 문구: 매칭 실패 문구(결정 7)는 이미 출력에 반영돼 있다. 전환으로 새 이슈 코드는 만들지 않는다. 연결하지 않은 호출은 기존의 "주소만" 호출과 같은 형태(`http_endpoint` 노드)로 나오고, 모호한 호출은 기존 `SERVICE_TARGET_AMBIGUOUS`를 쓴다.

## PR 리뷰 반영 (2026-12-08)

| # | 변화 | 표본·테스트 | 기존 → 반영 후 | 근거 |
|---|---|---|---|---|
| R1 | 다른 언어와 함께 있는 PHP의 API가 새로 나옴 | 표본 devboard, name_clash_shop, polyglot_shop, robot_shop, microshop | PHP 파일을 버림 → PHP API·OpenAPI 문서·서비스 노드가 Spring·Node 결과 뒤에 더해지고, 그에 따른 연결·이슈가 생김. 기존 언어의 결과는 그대로 | 99d40e4(`languages.merge()`), 서비스 이름이 겹치면 폴더 경로(4fa0f17, 결정 8) |
| R2 | 언어 분석 실패 저장소의 로그 전용 API는 Shadow가 아님 (Mapper) | `test_a_log_only_api_of_a_repository_whose_language_analysis_failed_is_not_shadow`, `test_a_log_only_api_after_a_language_failure_is_not_shadow_in_the_mapping` | status shadow → unknown, `usage.reason`은 `ok` 그대로, `usage.undetermined` = `language_analysis_failed`(새 값) | 리뷰 1. `LANGUAGE_ANALYSIS_FAILED`가 있을 때만. 실패한 분석기의 서비스를 알 수 없어 그 저장소의 서비스 전체와 어느 코드에도 없고 명세에 있는 서비스가 대상. 2차 리뷰: Shadow가 될 수 있던 API(명세에 없음, 2xx 응답, 문서 페이지 아님)에만 붙인다 |
| R3 | IR이 고쳐 쓴 연결선에 옛 연결의 흔적이 남지 않음 | `test_an_edge_the_ir_writes_keeps_nothing_of_its_old_link` | 남던 `target_candidates`, 옛 `service_name`·`api_match` basis(주소만 남는 선), 그 선의 `SERVICE_TARGET_UNVERIFIED`·`HTTP_CLIENT_UNRESOLVED`·`EDGE_UNRESOLVED` → 지움(basis는 `configured_address`·`code_reference`) | 리뷰 3 |
| R4 | IR 연결이 옛 연결과 같을 때 옛 연결기의 모호 이슈 제거 | `test_two_spring_services_sharing_a_name_take_their_own_logs` (host orders) | `SERVICE_TARGET_AMBIGUOUS` 남음 → 지움(IR은 모호하지 않다고 판단, 결정 1). #134(옛 연결기 제거)와 출력이 같아짐 | 리뷰 3 |
| R5 | 대상이 바뀐 sink에 옛 path가 남지 않음 | `test_a_sink_whose_target_the_ir_changes_does_not_keep_the_old_path` | 새 대상 + 옛 path → 새 대상, path 없음 | 리뷰 4 |
| R6 | 결정 1로 연결하지 않은 호출이 이유를 남김: 호스트가 스캔 안의 서비스 이름(spring.application.name 등)이거나, 호출자가 닿지 않는 네트워크의 Compose 키일 때 (Spring·Node·PHP 호출자 모두) | 표본 link_rules_shop `MemberController.java:23`(S4, host order-svc), `reports/src/app.js:7`(N2, host orders). `test_ir_unreached_host_reason.py` 13개(수정 전 9개 실패), `test_a_spring_call_in_a_mixed_scan_reaches_a_spring_service_by_its_build_folder`(back-service), `test_two_spring/node_services_sharing_a_name_take_their_own_logs` | 이슈 없음 → `SERVICE_TARGET_UNVERIFIED` "order-svc is a service name, not a Compose service on the caller's networks; services of that name: order-svc", "the Compose service orders is not on the caller's networks; services of that name: order-svc". 형식은 Compose 밖 호출자 이유와 같음. 연결(to, resolution, basis)은 그대로 | 4차 리뷰. 결정 1은 그대로, 이유만 더함. 기존 이슈 코드라 새 코드 없음 |

- 리뷰 5(PHP 흐름 이슈를 PHP 자기 Compose 이슈 수로 자름)는 지금 표본에서 두 수가 같아 출력 변화가 없다.
- R2는 Mapper 출력(`inventory.json`)만 바꾸고 코드 스캔 출력은 그대로다. R3~R5는 표본 22개·공개 저장소 30개에서 수정 전(4e81a0d)과 출력이 같다. 바뀌는 것은 위 테스트뿐이다.
- 4차 리뷰(2026-12-08, R6): 연결 규칙(결정 1)은 바꾸지 않고 이슈만 더한다. 표본 22개 중 link_rules_shop만 이슈 2개가 늘고, 공개 저장소 30개는 수정 전(bf1bb13)과 출력이 같다(0개 변화).
- 2차 리뷰(2026-12-08): PHP 보기의 Compose 읽기도 PHP 실패 격리 안에서 한다. 읽기가 실패하면 PHP만 `LANGUAGE_ANALYSIS_FAILED`로 빠지고 Spring·Node 결과는 그대로다. 실패가 없으면 출력 변화 없음.
