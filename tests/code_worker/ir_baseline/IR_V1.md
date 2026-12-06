# 공통 IR v1 (4단계 확정본, 6단계 어댑터 추가)

코드: `apps/code-worker/src/sade_code_worker/scan/ir/`.

**9단계(기존 연결 코드 제거) 이후**: HTTP 호출 연결과 개인정보 HTTP sink는 IR만 쓴다(`ir/output.py`). Node.js·Spring·PHP의 기존 연결 코드(`scan/linking.py`, Spring `_link_http_services`의 HTTP 호출 부분)는 지웠고, 분석기는 연결하지 않은 edge만 만든다. 어댑터는 항상 기록하고, `SADE_IR_OUTPUT_<언어>` 플래그는 무시한다(0으로 꺼도 기존 경로가 없다). 섀도 모드는 경로(routes) 비교만 남았다. 아래 1·6·6-1절의 호출 비교와 언어별 어댑터 목록은 9단계 전 기록이다.

출력이 바뀌지 않도록 IR 쪽으로 옮긴 기존 동작: (1) 기존 이름 규칙(`linking.py`, 링크 계산기 `common="node"`)이 서비스로 연결했을 주소만 호출은 basis `configured_address`와 사유가 있으면 `SERVICE_TARGET_UNVERIFIED`를 남긴다(Spring 단독 스캔은 그 규칙을 쓴 적이 없어 제외). (2) 서비스·속성 키로 연결한 호출의 resolution은 `candidate`, Spring→Spring 연결 edge의 evidence에 대상 Compose 줄. (3) 주소 없는 속성 키 호출(호출자 규칙)은 전체 요청 경로가 안 맞으면 서비스 경로로 맞춘다(`links._choose_api(bare=True)`, nashtech-garage/yas).

## 1. 켜고 끄기

- 환경변수 `SADE_IR_SHADOW`에 쉼표로 어댑터를 적는다.
  - 어댑터 이름: `express`, `koa`, `nestjs`, `fastify`, `nextjs`, `spring`, `laravel`, `symfony`, `slim`
  - 묶음: `node`(= express, koa, nestjs, fastify, nextjs), `php`(= laravel, symfony, slim), `all`
  - 비어 있거나 설정하지 않으면 꺼진다. 이때 어떤 어댑터도 사실을 기록하지 않는다.
- 켜면 스캔마다 `ir.shadow.REPORTS`에 보고서가 쌓인다(최근 20개). 차이가 있으면 로그에 경고를 남긴다.
- 비교 중에 예외가 나도 스캔으로 전파하지 않고 로그만 남긴다.

## 2. 사실 원장 (`facts.py`)

| 사실 | 필드 | 뜻 |
|---|---|---|
| Mount | id, service, parent, child, path, location, kind, conditions, status, pattern, syntax | 라우터를 부모 아래에 연결한다. kind는 `root`, `orphan`, `router`, `context-path`, `route-handler` 중 하나다 |
| Route | id, framework, router, method, path, location, conditions, status, **auth**, syntax, request_conditions | 라우터에 등록한 메서드와 상대 경로 |
| Call | id, service, framework, location(file, line, start_byte), method, url, library, base, status, path_known, suffix, service_hint | 호출 지점 하나에서 보내는 HTTP 요청 |
| Config | service, key, value, source | 배포 설정. 키는 `name`, `language`, `host`, `port`, `env:NAME`, `network:<net>`, 설정 키 |
| DB | service, location, technology, table, operation | DB 접근. 4단계에서는 기록하지 않는다(`jdbc_access`는 이동 후보) |

**경로와 URL은 조각 목록이다.**

- `Literal(text)`: 고정 문자열
- `Param(name)`: 요청 시점에만 정해지는 값. `{name}`으로 표시한다
- `EnvRef(name, default)`: 환경변수. `default`는 소스에 적힌 대체값이다
- `ConfigRef(key, default)`: 설정 키(`${member.url}`, `server.context-path`)
- `Unknown(reason)`: 정적으로 알 수 없는 값

**상태는 `Status(state, reason)`로 적는다.**

- state는 `resolved`, `partial`, `unresolved` 중 하나다.
- URL을 풀지 못한 호출도 버리지 않고 Call로 남긴다. 상태는 partial 또는 unresolved이고, 사유를 함께 적는다.
- 기존 분석기가 버리는 호출은 id 끝에 `:dropped`를 붙인다. 보고서의 `kept_calls_the_existing_path_drops`에 나온다.

**인증(Route.auth)**

- 체인 키 `"router|router…@prefix"` → `{경로: 언어별 판정}` 형태로 저장한다.
- 언어별 판정 결과를 그대로 옮기기만 한다. 계산기는 이 값을 읽지도, 다시 쓰지도 않는다.
- Spring은 게이트웨이 규칙을 적용한 뒤의 최종 판정을 옮긴다.

## 3. 계산기

| 계산기 | 파일 | 입력 → 출력 |
|---|---|---|
| 값 | `values.py` | 조각 목록과 Config → `Value(text, state, reasons)` |
| 경로 | `paths.py` | Mount 그래프 → `ComputedRoute`(서비스 경로 `raw`, 전체 요청 경로 `full`) |
| 연결 | `links.py` | Call과 Target(name, hosts, ports) → `Link`(service, target_api) |

**값 계산기 규칙**

- 배포에서 정한 값이 우선한다.
- 배포에 값이 없고 소스 기본값만 있으면 그 기본값을 쓰고, 결과는 partial이 된다.
- 키가 선언돼 있지만 값이 하나로 정해지지 않으면(프로파일 충돌 등) unresolved다.
- URL에서 경로가 시작되기 전에 Param이 나오면 unresolved다.

**경로 계산기**

- 체인은 최대 13단계까지 따라간다. 같은 라우터에 두 번 들어가지 않는다.
- context-path Mount는 서비스 경로가 아니라 전체 요청 경로에만 붙는다.
  - 서비스 경로는 인벤토리에 쓴다.
  - 전체 요청 경로는 서비스 연결과 개인정보 sink 대상에 쓴다.
- route-handler Mount(`app.all('/x*', router)`)는 접두사를 떼지 않는다. 패턴에 맞는 라우트만 통과시킨다.

**연결 계산기**

- 포트 필터: 대상 서비스가 포트를 선언했으면 URL의 포트가 그중 하나여야 한다.
- 자기 서비스 제외: 다른 후보가 남을 때만 자기 서비스를 뺀다.
- 후보가 여럿이면 아무것도 연결하지 않는다.
- API 선택은 주입한 매칭 함수로 한다. 기본은 `api_matching.match_target_api`이다.

## 4. 프레임워크 정책 (`policy.py`, 파이썬 표)

| 항목 | 표 또는 함수 |
|---|---|
| 선언 명칭(사람이 읽는 문구) | `DECLARATION_NOUN`. 해당 없으면 `GENERIC_NOUN` = "API declaration" |
| 경로 결합 | `join(syntax, base, tail)`. `spring*` 문법은 메서드 매핑의 끝 슬래시를 유지한다 |
| 경로 문법 해석 | `templates(syntax, raw)`. 아래 참고 |
| 경로를 못 풀어도 목록에 올리는지 | `LISTS_UNRESOLVED_PATHS = {"spring", "spring-raw", "listed"}`. `listed`는 6단계 옮겨 적기 어댑터의 문법이다 |
| route-handler 통과 조건 | `accepts(syntax, pattern, raw, verb)` |
| 매칭 우선순위 | 모든 프레임워크 공통. 리터럴 세그먼트가 `{변수}`보다, 정확한 메서드가 `*`보다 우선한다(Spring 연결기 규칙) |

`templates(syntax, raw)`는 문법별로 다르게 해석한다.

- `express4`, `express5`: 선택 세그먼트와 그룹을 변형 경로로 펼친다.
- `spring`: `//`를 하나로 합치고 앞에 `/`를 붙인다.
- `spring-raw`: 애플리케이션 컨텍스트가 없는 경우다. `${}`를 그대로 둔다.
- `nestjs`: Express에 한 번만 넘긴다.
- `listed`, `template`(라이브러리 API): 분석기가 계산한 경로를 그대로 쓴다.

매칭 실패 문구는 대상 서비스의 프레임워크 명칭을 따른다. 대상 서비스가 Spring이면 기존 문구와 글자 하나까지 같다. 대상 서비스에 API가 하나도 없거나 프레임워크가 여럿이면 중립 문구(`API declaration`, 예: "No API declaration matches the call")를 쓴다(결정 7). 이유 코드(`TARGET_API_UNRESOLVED`)는 바뀌지 않는다.

## 5. 어댑터

**Express** (`node/ir_facts.py`, `ExpressRecorder`)

- 훅 위치: `node_express.py`의 build, walk_event, router_as_handler, route_ops
- 조각 변환:
  - EnvValue → EnvRef
  - EnvDefault → EnvRef(default 포함)
  - 문자열·정수 상수 → Literal
  - 템플릿 → Param
  - 그 밖의 값 → Unknown

**NestJS** (`NestRecorder`)

- 체인: 루트 → 전역 prefix(exclude 반영) → URI 버전 → 모듈 prefix → 컨트롤러 → 메서드
- 계산기는 바꾸지 않았다. 정책 한 행만 추가했다(약 25분).

**Spring** (`spring_boot/ir_facts.py`, `SpringRecorder`)

- 서비스마다 root Mount를 만든다. context-path는 Mount와 Config 둘 다로 남긴다.
- Mount 순서: Data REST base → addPathPrefix → 클래스 매핑. Route는 메서드 매핑이다.
- 등록 조건과 요청 조건(headers, params, consumes)을 함께 남긴다.
- Call은 HTTP 엣지마다 하나다.
  - OpenFeign url은 `ConfigRef(spring.cloud.openfeign.client.config.<name>.url)`이다.
  - 속성 주소는 ConfigRef다.
- RestTemplate의 비문자열 URL은 partial Call로 남긴다(`:dropped`).

**옮겨 적기 어댑터 (6단계)** (`ir/listed.py`, `record_listed_route`)

Fastify, Next.js, Laravel, Symfony, Slim은 새로 해석하지 않는다. 기존 분석기가 목록에 올린 행을 그대로 사실로 옮긴다.

- 서비스·프레임워크마다 root Mount 하나(`listed:<서비스>:<프레임워크>`), 행마다 Route 하나.
- 경로는 `Literal` 하나. 분석기가 경로 없이 올린 행(PHP의 `API_MAPPING_UNRESOLVED`)은 `Unknown`이고, 문법 `listed`가 `LISTS_UNRESOLVED_PATHS`에 있어 null 경로로 목록에 오른다.
- 인증 판정(`code.access`, `auth_evidence`)은 그대로 옮긴다.
- 라이브러리 API(swagger-ui-express 등)도 같은 함수를 쓴다(`library:` 라우터, 문법 `template`, id는 4단계와 같음).
- Fastify·Next.js: `node/__init__.py`가 라이브러리 API를 더하기 전에 옮긴다. 호출은 4단계부터 언어 공통으로 기록하던 `record_call` 그대로다.
- PHP (`php/ir_facts.py`): 행과 서비스 설정(`record_services`, 언어 `php`)을 옮기고, HTTP 호출마다 Call 하나를 남긴다. 분석기는 정적인 절대 http(s) URL만 읽으므로 그 밖의 URL은 `Unknown`(unresolved)이다. 개인정보 sink 키를 위해 PHP `Sink`에 호출 시작 바이트(`start`)를 더했다. 출력에는 나가지 않는다.
- Composer 프로젝트가 아닌 plain PHP(프레임워크 `php`)는 대상이 아니다.

**경로는 옮겨 적기로 둔다 (2026-12-06 결정)**

- Fastify, Next.js, Laravel, Symfony, Slim의 경로는 각 분석기가 계산한 값을 옮겨 적는다. 공통 계산기로 다시 계산하지 않는다.
- 9단계(기존 코드 제거)에서 이 다섯 분석기의 경로 계산 코드는 제거 대상이 아니다. 공통 계산기가 그 경로를 계산하지 않으므로, 지우면 경로가 없어진다.
- 공통 계산기로 다시 계산하는 일은 9단계 이후 프레임워크별로 따로 진행한다(§7의 표현 항목이 그때 필요하다).
- 경로를 못 푼 행을 null 경로로 남기는 규칙(`LISTS_UNRESOLVED_PATHS`의 `listed`)은 승인됐다.

**Spring 어댑터가 공통 단계에 넘기는 읽기 함수** (결정 3)

공통 모듈은 Java나 Kotlin을 직접 읽지 않는다. 언어 계층(`languages.py`)이 아래 두 함수를 넘겨준다.

- `spring_boot/history.py`: API 이력용 핸들러 식별(Java, Kotlin)
- `spring_boot/gateway_dsl.py`: Spring Cloud Gateway RouteLocatorBuilder 선언(Java, Kotlin)

## 6. 섀도 비교 범위

**routes**

- (service, method, path)를 키로 비교한다. 위치(file, line)는 다중집합으로 비교한다.
- `code.access`와 `auth_evidence`가 같은지 본다.

**calls (Node, PHP)**

- 둘 다 `linking.py`가 연결하므로 같은 재현으로 비교한다.
- (서비스, 파일, 줄, 메서드, 대상 종류, 대상, 경로, target_api) 행 집합을 비교한다.

**calls (Spring)**

- 요청 경로를 비교한다.
- target_api는 기존 연결기가 고른 서비스 안에서 전체 요청 경로로 찾는다.
- OpenFeign `name=` 후보에는 API를 고르지 않는다.

**호스트 → 서비스 결정은 아직 Spring과 Node 규칙이 다르다.** 5단계에서 세 정책으로 나눴고(아래 6-1), 공통 규칙은 Spring 방식으로 정했다(결정 6).

## 6-1. 5단계 그림자: 연결 정책과 개인정보 sink 후처리

출력은 바꾸지 않는다. 보고서의 `stage5`에만 남고 `diffs`에는 들어가지 않는다.

**연결 정책 (결정 6, `policy.py` 표, `links.py`)**

| 정책 | 무엇에 따라 정하나 | 규칙 |
|---|---|---|
| 호출하는 쪽 (`CALLER_RULES`) | 호출 프레임워크의 선언 | URL에 호스트가 없을 때만: OpenFeign `name=`(서비스 후보, API는 고르지 않음), 기존 분석기가 주소를 읽은 속성 키(`@Value` 등, `Call.property_key`)의 단어(`GENERIC_KEY_PARTS` 제외, API가 맞을 때만 연결). OpenFeign url 자리표시자는 여기에 해당하지 않는다(선언된 URL을 못 풀면 연결하지 않음, X2) |
| 대상 서비스 쪽 (`TARGET_RULES`) | 대상 프레임워크 | 포트 없는 URL은 80/443, Compose 포트가 없으면 `server.port`, 포트를 모르면 연결하지 않음, 매칭은 전체 요청 경로(context-path 포함)로 하고 답은 서비스 경로로 |
| 공통 (`COMMON_RULE = "spring"`) | 모든 프레임워크에 하나 | 호출자의 Compose 네트워크 안의 서비스 키·별칭만 이름으로 닿는다(OTEL_SERVICE_NAME은 주소가 아니다). Compose 밖 호출자는 연결하지 않고 주소만 남기며, 사유에 "호출자 배포 정보 없음"과 같은 이름의 서비스를 적는다. 자기 서비스로 가는 호출도 남긴다. `node` 규칙(스캔 전체 이름, 자기 서비스 제외)은 4단계의 linking.py 재현에만 쓴다 |

- 보고서 `stage5.links`: 기존 출력과 다른 호출만, 사유(`reasons`)와 함께. `stage5.common`: 쓴 공통 규칙.
- 후보가 둘 이상이면 연결하지 않는다(`ambiguous`).

**개인정보 sink 후처리 (`sinks.py`)**

- 키는 (file, 호출 start_byte). 흐름의 sink는 (file, line)만 가지므로, 그 줄의 Call 사실이 하나일 때만 start_byte를 정한다.
- 그 줄에 Call 사실이 없으면 `kept_no_call`, 여럿이면 `kept_several_calls`: 기존 값을 그대로 두고 건수만 센다.
- 대상이 모호하거나 주소를 모르면 채우지 않고 사유를 남긴다(`not_filled`).
- 그 밖에는 연결된 서비스와 그 API의 서비스 기준 경로(Inventory 행을 가리키는 값, 결정 6), 연결이 없으면 외부 호스트와 요청 경로로 채운다. 기존과 같으면 `unchanged`, 다르면 `filled`. 매칭은 전체 요청 경로로 한다.
- Spring은 `analyzer._sinks`의 (file, start_byte) 표를 그대로 쓰도록 Call 사실의 위치에 start_byte를 넣었다(`SpringRecorder.sites`).

**기존 경로와 달라지는 점 (출력 전환 때 생길 차이)**

- 기존 경로가 버리던 호출이 연결된다: polyglot_shop `MemberController.java:17` → bff `/api/carts/{id}`(정답과 같음). 메서드 매개변수를 `Param`으로 기록해서 경로 매칭이 된다.
- target_api는 서비스 기준 경로(`/api/members/{id}`)로 기존과 같다. 개인정보 sink는 지금 출력이 전체 요청 경로(`/member/api/members`)를 쓰므로, 전환 때 서비스 기준 경로로 바뀐다(결정 6, 의도된 변화).

**꺼져 있을 때 비용**

- 그림자가 꺼져 있으면 IR 모듈을 import하지 않는다. 남는 것은 플래그를 읽는 `ir/__init__.py`와 출력 문구에 쓰는 `ir/policy.py`뿐이다(`test_shadow_mode_off_imports_no_ir_module`).

## 7. 표현하지 못하는 것 (Next.js·PHP 점검 결과, v1 후보)

6단계 어댑터는 분석기가 계산한 최종 경로를 옮겨 적으므로 아래 항목이 필요하지 않았다. 이 프레임워크들의 경로를 공통 계산기로 다시 계산하려 할 때 필요하다.

| 항목 | 예 | 현재 처리 |
|---|---|---|
| Param 종류 | Next `[...slug]`, `[[...slug]]`, Laravel `{id?}` | 없음. `Param(name)`만 있다 |
| Param 제약 | Laravel `where`, Slim `{id:[0-9]+}`, Symfony requirements | 없음 |
| 호스트·도메인 라우팅 | Laravel `Route::domain`, Symfony `host` | 없음. Mount.host 후보 |
| 선택 세그먼트 그룹 | Slim `[/{id}]` | `policy.templates`에서만 다룰 수 있다 |
| 리소스 확장 | Laravel `Route::resource` | 어댑터가 Route 여러 개로 펼쳐야 한다 |
| 로캘 접두사 | Symfony `_locale` | Mount 여러 개 |
| basePath | Next `basePath` | ConfigRef Mount로 표현할 수 있다 |
| 미들웨어 matcher | Next `middleware.ts` matcher | Mount가 아니다. 인증은 그대로 전달한다 |
| 게이트웨이 전달 선언 | SCG, nginx, Kong의 경로 재작성 | 별도 사실("Forward")이 v1 후보 |
| Koa | — | 기존 스캐너가 지원하지 않아(FRAMEWORK_UNSUPPORTED) 비교 대상이 없다 |

## 8. 알려진 한계

- 여러 값을 조합해 평가한 결과(예: 문자열 연산)는 Literal 하나로 기록한다. 어느 부분이 환경변수에서 왔는지는 남지 않는다.
- Nest 전역 prefix는 평가된 Literal로 기록한다. 환경변수에서 왔더라도 EnvRef가 아니다.
- DB 사실은 아직 기록하지 않는다.
- 개인정보 sink 후처리는 줄 단위로 Call을 찾는다. 같은 줄에 Call이 둘 이상이면 정하지 못하고 기존 값을 둔다(IR 표본에서는 0건).
