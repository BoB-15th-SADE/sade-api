# 여러 종류의 CSV 업로드 확인용

회사가 로그를 여러 CSV로 따로 줄 때를 흉내 낸 작은 쇼핑몰 로그다. 다섯 파일을 한 번에 올리고 반영하면 아래 결과가 나와야 한다.

| 파일 | 모양 | 내용 |
|---|---|---|
| `gateway_access_node1.csv` | UTF-8, 쉼표 | api-gateway 1번 서버. order, cart, review로 전달 |
| `gateway_access_node2.csv` | 위와 같은 컬럼 | api-gateway 2번 서버. 매핑을 1번과 같이 쓴다. `req-0007`은 order 자기 로그에 없다 |
| `gateway_access_node1_reexport.csv` | 위와 같은 컬럼 | 1번 서버를 겹치는 기간으로 다시 내보낸 파일. 2행은 1번 파일과 같고, 1행(`req-0008`)만 새것 |
| `order_service_cp949.csv` | CP949(한국어 Excel), 탭, 한국어 컬럼 이름 | order 서비스 자기 로그. `요청` 칸이 `GET /orders/1001 HTTP/1.1` 모양 |
| `order_outbound_calls.csv` | 세미콜론 | order가 부른 payment, 외부 PG, cart, DB |

매핑 (컬럼이 같은 파일은 매핑 하나, 같은 컬럼 이름은 다른 파일에서 같이 채워진다)

- gateway 파일: `time`→`@timestamp`, `app`→`service.name`, `app_type`→`service.type`, `upstream`→`destination.address`, `method`, `uri`→`url.path`, `status`, `client_ip`, `x_forwarded_for`→`network.forwarded_ip`, `request_id`
- order 파일: `시각`→`@timestamp`, `서비스`→`service.name`, `요청`→ 메서드와 경로 모두 "요청 줄에서", `응답코드`→ 상태, `요청ID`→`http.request.id`, `서버`→`host.name`
- outbound 파일: 이름이 흔한 컬럼이라 자동으로 채워진다. `direction`(OUTBOUND → egress), `destination`, `port`

올릴 때 (저장 단계 중복 처리)

- 다시 내보낸 파일의 2행은 "이미 보낸 행"으로 빠지고 1행만 보낸다. 같은 다섯 파일을 한 번 더 올리면 모든 행이 "이미 보낸 행"이고 새로 저장되는 행은 없다.
- 9월 1일 줄 2개는 보관 기간(30일)보다 오래되어 저장하지 않고, "저장 결과 확인"에 그 수가 경고로 나온다.
- X-Forwarded-For `203.0.113.10, 10.0.1.1`은 `203.0.113.10` 하나로 저장된다.

기대 결과 (Inventory, 분석 단계 중복 처리)

| 서비스 | API | 호출 | 어느 로그에서 | 왜 |
|---|---|---|---|---|
| order | GET /orders/{id} | 4 | 서비스 2 + gateway 2 | `req-0001`·`req-0005`는 gateway에도 있지만 같은 요청이라 order 로그로 한 번. `req-0007`·`req-0008`은 order 로그에 없어 gateway 줄로 센다 |
| order | POST /orders | 1 | 서비스 | gateway의 같은 요청(`req-0002`)은 빠진다 |
| order | GET /orders/health | 1 | 서비스 | gateway를 거치지 않은 요청 |
| cart | POST /cart/items | 2 (201, 500) | gateway | cart는 자기 로그가 없다 |
| cart | GET /cart/items/{id} | 1 | 호출한 쪽 | gateway 로그에 그 요청이 없다 |
| review | GET /reviews/{id} | 1 | gateway | review는 자기 로그가 없다 (9월 2건은 저장 안 함) |
| payment | POST /payments | 1 | 호출한 쪽 | payment는 로그가 없다 |
| api.payments.example.com | POST /v1/payments/confirm | 1 | 호출한 쪽 | 외부 API |

- `orders-db:5432`로 나가는 줄은 API가 아니다 (DB 호출, Flow에는 database로 나온다).
- Flow(`log_flow`)는 예전 규칙 그대로다 (이 브랜치에서 바꾸지 않음).

파일은 테스트용으로 만든 값이다. 실제 고객 데이터가 아니다.
