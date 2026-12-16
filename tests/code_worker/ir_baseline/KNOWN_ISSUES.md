# 기존 버그 후보 (공통 IR 리팩터링 중 발견)

리팩터링 1단계 안전망을 만들며 발견한 기존 동작의 문제다. 고치기로 정한 단계 전에는 손대지 않고, 고칠 때 이 목록을 갱신한다.

| # | 문제 | 표본 | 처리 |
|---|---|---|---|
| 1 | Spring `@Value` 필드에 문자열을 이어 붙인 URL(`paymentUrl + "/v1/charges"`)의 RestTemplate 호출이 edge도 이슈도 없이 사라진다. 그 호출의 개인정보 흐름(cardNumber)도 같이 사라진다 | spring_shop `OrderController.java:25`, polyglot_shop `MemberController.java:17` | 호출은 7단계에서 해결: 새 경로 출력이 그 호출의 edge를 만든다(시작 API·내부 경로 포함, EXPECTED_CHANGES S1~S3). 개인정보 흐름도 해결: URL 모양과 상관없이 RestTemplate 요청 호출을 개인정보 HTTP sink로 표시한다(대상·경로는 IR 출력이 채움, `test_known_misses.py` xfail 해제) |
| 2 | 같은 호출의 개인정보 sink 대상 경로(`/member/api/members`, context-path 포함)와 flow edge `target_api`(`/api/members`)가 다르다 | spring_shop `OrderController.java:24` | 4~5단계: 공통 계산기가 서비스 기준 경로와 전체 요청 경로를 모두 계산해 해소 |
| 3 | Node 패키지가 있는 저장소에서 PHP 파일을 통째로 버린다 (`scan.without_php`). Spring + PHP 저장소도 같다 | polyglot_shop billing | 3단계에서 해결: PHP가 `languages.merge()`로 합쳐진다 (`test_php_in_merged_scan.py`) |
| 4 | 혼합 저장소에서 Node나 Spring 분석기 하나가 예외를 던지면 스캔 전체가 실패한다 | polyglot_shop | 3단계에서 해결: 실패한 언어만 빠지고 `LANGUAGE_ANALYSIS_FAILED` 이슈(상태 partial)가 남는다. 언어가 하나뿐이면 예전처럼 스캔 실패 (`test_mixed_failure_isolation.py`) |
| 6 | Spring과 Node.js 분석기가 각자 Compose 이슈를 flow issue 앞에 넣어, 두 언어가 함께 있으면 같은 Compose 이슈가 두 번 나온다 | Compose 오류가 있는 Spring + Node 저장소 | 기록만(기존 출력 유지). PHP는 3단계에서 한 벌만 더하지 않도록 했다 |
| 7 | PHP 서비스 이름이 다른 언어 서비스와 겹쳐도 바꾸지 않는다. Node.js는 `taken_names`로 피한다. 겹치면 PHP 라우트가 다른 서비스 이름으로 나오고, 같은 이름의 서비스 노드가 둘이 되어 그 이름으로 가는 호출이 `SERVICE_TARGET_AMBIGUOUS`로 연결을 잃는다 | name_clash_shop (PHP `acme/orders`↔Spring `orders`, PHP `acme/bff`↔Node `bff`) | 결정 8로 해결: Node와 같은 규칙(`SERVICE_NAME_FALLBACK`, 폴더 경로, 그것도 겹치면 `-php`)을 Composer 프로젝트에 적용. Compose 키로 이름을 정하는 plain PHP 사이트는 그대로다 |
| 8 | web 스타터가 있는 Spring 모듈인데 `/error`가 나오지 않았다. 원인: Boot가 등록하는 라이브러리 API(`/error`, Actuator, Security 페이지 등)는 `@SpringBootApplication` 클래스를 찾은 모듈에만 만든다(`spring_boot/library_endpoints.py:382` `LibraryEndpoints.generate`가 applications만 돈다. 호출은 `analyzer.py:2602`). 컨트롤러는 그 클래스 없이도 목록에 오른다. security 유무와는 무관하다(3단계 보고에서 security 때문이라고 쓴 것은 틀렸다) | polyglot_shop member-service | 표본 문제로 해소: 실행 가능한 앱이면 메인 클래스가 있어야 하므로 표본에 `MemberApplication.java`를 넣었다(정답 CHANGELOG 참고). 스캐너는 바꾸지 않았다. 메인 클래스 없는 모듈을 앱으로 볼지는 정하지 않은 채 둔다 |
| 9 | 결정 8로 이름이 바뀐 PHP 서비스의 런타임 로그가 선언한 이름(OTel service.name)을 쓰면, 매퍼(`mapping/names.py`)가 그 로그를 같은 이름의 다른 서비스에 붙였다. 같은 API가 폴더 이름 아래 코드만, 다른 서비스 아래 로그만으로 두 번 나왔다 | name_clash_shop + 로그 `orders GET /invoices/{id}` | 2026-12-06 해결: PHP 서비스 노드도 Node처럼 다른 이름(`aliases`: Compose 키, OTEL_SERVICE_NAME, composer 이름)을 남기고, 매퍼(`build._code_aliases`)는 다른 코드 서비스 이름과 같은 별칭을 버리지 않고 API 단위로 맞춘다(그 메서드·경로를 선언한 쪽, 둘 다 선언하면 붙이지 않음). 여러 스캔의 같은 이름(`scopes.py`)과 같은 규칙. `test_service_rename_mapping.py` |
| 10 | 같은 파일을 다른 순서로 넣으면 Spring 출력이 달라진다. (가) 정렬만: API·이슈(`at` 위치 포함)·call graph 함수 id·privacy flow 순서. 위치 참조를 가리키는 대상으로 바꾸고 정렬하면 같다. (나) 내용: 서비스 노드 evidence가 "애플리케이션 클래스 + 처음 읽은 컨트롤러"(`analyzer.py` 서비스 노드 `setdefault`)라서, spring_shop member-service는 순서에 따라 `DebugController.java:7` 또는 `MemberController.java:7`을 가리킨다. API·흐름·이슈가 생기거나 없어지지는 않는다. 실제 스캔의 입력 경로(GitHub 아카이브, GitHub API, ZIP 업로드)는 모두 같은 키(`_read_order`: 설정·빌드 파일 → Java/Kotlin → 나머지, 각각 경로순)로 정렬해 넘기므로 드러나지 않는다. ZIP 항목 순서를 뒤집어도 읽는 순서와 출력이 같다(`test_a_zip_upload_reads_its_files_in_one_order_whatever_the_entry_order`, 2026-12-06 확인). 정렬하지 않은 입력(테스트의 rglob 순서, Windows↔Linux)에서만 드러난다 | spring_shop (가·나), link_rules_shop (가). 다른 IR 표본은 같은 출력 | 기록만. `test_known_misses.py` xfail(strict) 두 개: 출력 그대로 / 내용만 |
| 11 | Composer 프로젝트가 아닌 PHP(웹 루트에서 파일 단위로 읽는 plain PHP)는 결정 8 규칙을 적용하지 않는다. Compose 키나 폴더 이름이 다른 언어 서비스 이름과 같아도 그대로 쓴다 | `test_php_in_merged_scan.py` 고정 테스트 | 기록만 |

## 정확도 개선 후보 (판정용 표본, 옛·새 경로가 똑같이 틀림)

7단계 판정(2026-12-06, 1차 8개·2차 3개)에서 정답과 다르고, 기존 경로와 새 경로의 출력이 같은 것이다. 전환으로 생긴 차이가 아니므로 이번 작업에서는 고치지 않는다. 정답은 `judgement_answers/`.

| # | 종류 | 표본 | 내용 |
|---|---|---|---|
| J1 | 서비스 이름 | express_realworld | package.json 이름 `@api/source`(정답)가 아니라 `source`로 나온다. 20개 라우트 모두 이 이름으로만 다르다 |
| J2 | 서비스 이름 | slim_skeleton | Composer 이름 `slim-skeleton`(정답)이 아니라 `service`로 나온다. 4개 라우트 |
| J3 | 놓친 라우트 | robot_shop ratings(PHP Symfony, `ratings/html/`) | `GET /api/fetch/{sku}`, `PUT /api/rate/{sku}/{score}`, `* /_health`가 나오지 않는다. 같은 서비스의 PHP→catalogue 호출(`CatalogueService.php:32`)도 없다 |
| J4 | 놓친 라우트 | spring_security_jwt_login `/logout`, symfony_demo `* /logout` | 보안 설정이 등록하는 로그아웃 경로가 나오지 않는다 |
| J5 | 놓친 호출 | spring_petclinic_microservices `CustomersServiceClient.java:36`, `VisitsServiceClient.java:43`(WebClient), robot_shop `CartHelper.java:40`(Apache HttpClient) | 서비스 간 호출이 edge로 나오지 않는다 |
| J6 | 연결 못 한 호출 | spring_petclinic_microservices genai `AIDataProvider.java:43·71·80`, `VectorStoreController.java:67`; robot_shop `cart/server.js:362` | 정답은 서비스(customers-service, vets-service, catalogue)로 연결되는데 대상을 정하지 못한다(unresolved) |
| J7 | 인증 판정 | laravel_realworld 7, robot_shop 32, spring_petclinic_microservices 20, symfony_demo 6 | 스캐너는 none_declared, 정답은 anonymous(nest_auth_jwt 로그인 1개는 2026-12-10 확인 때 이미 anonymous로 맞음). 정답 표기 기준 차이일 수도 있어 함께 본다 |
| J8 | Actuator | spring_petclinic_microservices 5개 서비스, robot_shop shipping | 정답에 없는 Actuator 경로가 나온다(정답은 노출 설정을 보고 불확실로 둠). Actuator 목록은 바꾸지 않는다는 규칙이라 기록만 |
| J9 | 경로·위치 | symfony_demo | `/{_locale}/blog/`·`/{_locale}/admin/post/` 끝 `/` 표기 차이, `BlogController.php` 라우트 두 개의 줄 번호(48 → 정답 49·50) |
| J10 | 연결 대상(주소) | microshop(2차) Gatekepper `pay-ship.service.ts`·`user-verse.service.ts`·`order-pro.service.ts` 16건 | 게이트웨이가 Compose 실행 때 쓰는 `.env.docker`(`http://payship` 등)가 아니라 `.env`의 `http://localhost:800x`를 읽어 서비스 대신 주소 localhost로 나온다. 정답은 서비스 payship·userverse로 연결(orderpro는 Compose 키 오타로 주소만) |
| J11 | 놓친 라우트(미지원 프레임워크) | microshop(2차) userverse(PHP Lumen 10) | Lumen 라우트 5개가 나오지 않아 Node→PHP 연결 대상 API가 없다. 지원 범위 밖(Laravel·Symfony·Slim만) |
| J12 | 놓친 개인정보 흐름 | microshop(2차) gatekepper `/auth/login`·`/auth/register`·`/checkout` → HTTP | 요청 본문의 password·email·name·address가 HTTP 호출로 나가는 흐름 5건이 없다 |
| J13 | 대상 API 경로 | piggymetrics(2차) `AccountServiceImpl.java:51·90` | Feign 호출의 target_api가 context-path(config 서버 `shared/*.yml`의 `/uaa`, `/statistics`)를 붙인 경로로 나온다. 정답은 서비스 기준 경로(`/users`, `/{accountName}`). config 서버 설정 파일을 서비스 설정으로 읽지 않는다. 같은 호출의 개인정보 sink 경로도 같다 |
| J14 | 놓친 호출 | piggymetrics(2차) `CustomUserInfoTokenServices.java:129`(account·statistics), `NotificationServiceImpl.java:40` | 서비스 간 호출 3건이 없다 |
| J15 | 연결 못 한 호출 | devboard(2차) `ApplicationController.php:84` | Laravel → node-service 웹훅 POST가 대상 미확정(unresolved). 정답은 서비스 node-service `POST /webhooks/application-status` |
| J16 | 인증·위치 | piggymetrics·microshop·devboard(2차) | 핸들러 안 HMAC 검사(microshop)를 required로 보지 못함. OAuth2 리소스 서버(piggymetrics, `@EnableResourceServer` 기본 규칙과 `ResourceServerConfigurerAdapter`)와 사용자 정의 API 키 미들웨어 별칭(devboard `'api.key'`, 401로 막는 클래스)은 2026-12-10 해결. Laravel 라우트 위치가 routes/api.php가 아니라 컨트롤러 메서드. Spring Security 기본 `/login`·`/logout`·Actuator가 정답보다 많이 나옴(J4·J8과 같은 종류) |

## 이번 리팩터링에서 고치지 않는 것 (별도 이슈)

정답을 쓰지 않은 표본에서 본 것이다. 이번 작업 범위 밖이라 기록만 한다.

| # | 프레임워크 | 문제 | 위치 |
|---|---|---|---|
| 5a | Fastify | `request.log.info({ email })`가 개인정보 흐름으로 잡히지 않는다 | fastify_shop `src/routes/items.js` POST / |
| 5b | Fastify | 라우트 옵션 `onRequest: [fastify.jwtVerify]`가 있어도 인증이 unknown이다 | fastify_shop `src/routes/items.js` GET /:id |
| 5c | Slim | `->add(new Auth())`(미인증이면 401 반환)를 붙인 라우트가 none_declared다 | slim_shop `public/index.php` POST /api/items |
| 5d | Next.js | 요청 본문의 `email`을 `fetch`로 보내는 흐름이 잡히지 않는다 | next_shop `app/api/users/[id]/route.ts` PUT |

## 이동 후보 (기록만)

| 대상 | 내용 |
|---|---|
| `spring_boot/jdbc_access.py`의 `_sql_details` | PHP(`php/plain.py`)가 빌려 쓴다. DB 공용 모듈 이동 후보. 이번 리팩터링에서는 옮기지 않는다 |
| `spring_boot/privacy_flows.py`의 `person_type` | PHP 개인정보 엔진이 빌려 쓴다. 개인정보 엔진은 손대지 않으므로 그대로 둔다 |
