# 7단계 언어별 화면 확인 체크리스트

순서: Node.js → Spring → PHP. 한 언어씩 플래그를 켜고, 아래 표본을 스캔한 뒤 화면에서 확인한다. 하나라도 어긋나면 그 언어는 켜지 않는다(목록 밖 차이 = 전환 불가, `EXPECTED_CHANGES.md` 판정 규칙).
표본은 `tests/code_worker/fixtures/ir/<이름>`. 전환 전 스캔(기존 출력)과 전환 후 스캔을 나란히 열어 비교한다(탭 두 개).

공통 화면 위치: `/flows`(연결선), `/inventory`(서비스 필터), `/apis/:apiRef` 개인정보 흐름 탭, `/code`(스캔 상세 → 이슈).
외부 호스트 노드는 `/flows`에서 "External" 그룹(`view:external`)을 펼치면 보인다.

---

## 1. Node.js (Express·NestJS) — 표본 link_rules_shop, name_clash_shop, express_shop, nest_shop, polyglot_shop

**Flow 연결선 (`/flows`)**
- [ ] N1 · link_rules_shop: `batch` 서비스 → `members`로 가던 선이 사라지고, `batch`에서 External의 host `members` 노드로 간다. 이슈 목록에 `SERVICE_TARGET_UNVERIFIED` "the caller has no deployment information (not in Compose); services of that name: members"가 그 선을 가리킨다.
- [ ] N2 · link_rules_shop: `reports` → `order-svc` 선이 사라지고 External의 host `orders`로 바뀐다.
- [ ] N3 · link_rules_shop: `catalog` → External host `shop-api`(주소) 선은 전환 전처럼 남는다. 바뀌는 것은 서비스 연결이 없다는 것(연결 없음)과 모호 이슈뿐이다(이슈는 4번 참고). 같은 이름 서비스 두 개 중 아무 쪽에도 선이 붙지 않아야 한다.
- [ ] N3 · name_clash_shop: 같은 이름 Node 서비스 둘이 각자 자기 로그/호출로만 이어진다(서로 섞이지 않음).
- [ ] 안 움직임 · express_shop, nest_shop: 선 개수와 양 끝 노드가 전환 전과 같다(선 클릭 시 호출 횟수도 같음). 사라지거나 새로 생기는 선이 없다.
- [ ] 안 움직임 · polyglot_shop: Node → PHP 선 그대로. 위 N1~N3 외의 선은 전환 전 화면과 하나씩 대조해서 같다.
- [ ] 안 움직임 · nodemailer 메일 호출(`test_mail_sent_with_nodemailer...`)은 기존 그대로.

**서비스 목록 (`/inventory` 서비스 필터)**
- [ ] name_clash_shop: 같은 이름 서비스가 필터에 각각 따로 나오고 개수가 전환 전과 같다. 하나로 합쳐지거나 사라지지 않는다.
- [ ] link_rules_shop: 서비스 이름·별칭 목록이 전환 전과 같다(OTel 이름 `order-svc`가 새 별칭으로 생기지 않음). 병합 화면(merge)에 새 후보가 뜨지 않는다.

**개인정보 흐름 (`/apis/:apiRef` → 개인정보 흐름 탭)**
- [ ] N4 · polyglot_shop(또는 `bff/src/app.js:15` 호출 API): 도착지가 `POST billing`이 아니라 `POST billing-api <서비스 기준 경로>`(예: billing-api /api/invoices)로 읽힌다.
- [ ] 주소 모르는 sink: 전환 전과 글자 그대로 같다.

**이슈 (`/code` → Scan details)**
- [ ] N3: `SERVICE_TARGET_AMBIGUOUS`가 `catalog` 호출에 붙는다. N1은 "주소만" 호출에 `SERVICE_TARGET_UNVERIFIED`가 하나 붙고(위 N1 항목), N2는 이슈 없이 "주소만" 호출로 나온다. 이슈는 `/code` 스캔 상세의 Issues 목록에 `code_flow /edges/N` 위치로 나온다(지도 선 상세에는 나오지 않음).
- [ ] 전환 전에 없던 이슈 코드가 목록에 없다.

---

## 2. Spring — 표본 spring_shop, polyglot_shop, link_rules_shop

**X1·X2(OpenFeign)는 새 경로를 고쳐 해결했다(2026-12-06). 아래 X1·X2 항목으로 다시 확인만 한다.**

**Flow 연결선**
- [ ] S1~S3 · 기존 경로가 버리던 호출에 선이 새로 생긴다: spring_shop `OrderController.java:25` → External `pay.example.com`(시작 API POST /api/orders), polyglot_shop `MemberController.java:17` → 서비스 `bff` GET `/api/carts/{id}`. 시작 API가 다른 API로 나오면 불합격.
- [ ] S4 · link_rules_shop `MemberController`: `order-svc` 서비스로 가던 선이 External host `order-svc`로 바뀐다(다른 네트워크).
- [ ] X1·X2: Feign `TARGET_URL`·선언 URL 못 푸는 호출이 전환 전처럼 연결되지 않거나(X2) 기본값 router로 간다(X1). `target-service`로 새 선이 생기면 불합격.
- [ ] 후보 연결이 화면에 어떻게 보이는지 · 판정용 표본 `tests/code_worker/fixtures/ir_judgement/piggymetrics`: `account-service` → `statistics-service`(`AccountServiceImpl.java:90`, PUT `/statistics/{accountName}`)와 → `auth-service`(`:51`, POST `/uaa/users`)는 Feign 이름으로 잡은 후보 연결(`resolution=candidate`, `basis=service_name`)이다. `/flows`에서 확정 연결(주소로 연결)과 구별되어 보이는지(선 모양·표시·선 상세의 근거 문구), 전환 전 화면과 같은지 본다. 확정 연결처럼 보이면 화면 쪽 확인 필요로 기록한다(출력 변화 아님, `EXPECTED_CHANGES.md` 참고).
- [ ] 안 움직임: 위 외 Spring 선(Gateway 라우트 포함)과 API 목록(경로)이 전환 전과 같다.

**서비스 목록**
- [ ] Spring 서비스 이름·`context-path` 별칭이 전환 전과 같다. 필터 개수 동일.

**개인정보 흐름**
- [ ] S5 · spring_shop `OrderController` register: `member-service /member/api/members` → `member-service /api/members`(서비스 기준 경로, context-path 제거).
- [ ] S1: `pay.example.com` 쪽 cardNumber 흐름은 이번 전환에서도 보이지 않는다(전환 전과 같음).

**이슈**
- [ ] 새 이슈 코드는 `SERVICE_TARGET_UNVERIFIED`(Compose 밖 호출자) 하나. 모호 호출은 `SERVICE_TARGET_AMBIGUOUS` 그대로. S1·S3·S4 호출은 이슈 없이 "주소만" 호출.

---

## 3. PHP (Laravel·Symfony·Slim) — 표본 laravel_shop, symfony_shop, slim_shop, polyglot_shop

**Flow 연결선**
- [ ] P1 · `orders/routes/api.php` 호출 3건(줄 4·5·6, Compose 없는 구성): `inventory` 서비스로 가던 선이 External host `inventory`로 바뀐다. 이슈 목록에 `SERVICE_TARGET_UNVERIFIED`(후보 inventory)가 호출마다 하나씩 나온다.
- [ ] 안 움직임 · laravel_shop, symfony_shop, slim_shop(Compose 있는 구성): 선·노드·호출 횟수가 전환 전과 같다. 기존에 버려지던 PHP 호출이 새로 나오지 않는다.
- [ ] 안 움직임 · polyglot_shop: Node → PHP, PHP → Node 선 그대로.

**서비스 목록**
- [ ] PHP 서비스가 이름만으로(별칭) 잡히던 것이 줄어도, 서비스 필터의 항목 수는 전환 전과 같다. 같은 이름 서비스가 합쳐지지 않는다.
- [ ] 병합 화면(merge)에 새 후보가 뜨지 않는다.

**개인정보 흐름**
- [ ] laravel_shop `OrderController.php:19`: 도착지 문구가 전환 전과 글자 그대로 같다(주소를 몰라 채우지 못함).
- [ ] symfony_shop, polyglot(PHP→bff): 전환 전과 같다. P1 호출에 sink가 있으면 `inventory <경로>`가 외부 주소 형태로 읽힌다.

**이슈**
- [ ] P1 호출은 "주소만" 호출로 나오고, 원래 붙던 `TARGET_API_UNRESOLVED`(줄 5) 대신 `SERVICE_TARGET_UNVERIFIED`가 붙는다.

---

## 되돌리기

1. 해당 언어의 플래그를 끈다(다른 언어는 그대로 둔다).
2. 같은 저장소·커밋으로 스캔을 다시 돌린다(`/code`에서 재스캔).
3. 다시 확인: 이 절의 변화 항목이 전부 전환 전 모양으로 돌아왔는지(N1~N4 / S1~S5 / P1), `/flows` 선 개수·External 노드 수, 서비스 필터 개수, 개인정보 흐름 도착지 문구, 이슈 목록이 전환 전 스캔과 같은지.
4. 이전 스캔 결과가 화면에 남아 있으면 새 스캔이 최신으로 보이는지(스캔 시각) 먼저 확인한다.
