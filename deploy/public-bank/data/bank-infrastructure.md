# Meridian 금융 API 운영 환경

## 채널과 신뢰 경계

모바일 채널과 제휴 채널은 각각 NGINX 진입점을 사용한다. 모바일 이체는 `mobile-gateway`가 `/v1/transfers`를 `transfer-service`로 전달한다. 제휴 채널의 `partner-gateway`는 `/open-banking/`을 `partner-service`로 전달하며 Solace Treasury에 등록된 대역을 허용한다. 게이트웨이의 허용 결정은 네트워크 접근 근거다. 개별 고객의 계좌를 읽을 권한은 앱에서 동의와 계좌를 대조한 결과로 확인한다.

원장 분개, 이상거래 확인, 동의 조회, 알림 발송은 서비스 간 호출이다. 외부 도달성을 검토할 때는 같은 환경의 게이트웨이 규칙과 실제 업스트림 전달 또는 앱 도달 기록을 함께 본다. 내부 호출만 관측된 경로에는 외부 차단 여부를 별도 확인 사항으로 남긴다.

## 애플리케이션과 데이터 저장소

| 구성 | 확인한 기술과 처리 | 보안 검토 지점 |
| --- | --- | --- |
| 원장 (`ledger-service`) | Kotlin 1.9.25, Spring Boot 3.3.5, Spring MVC·Security. `JdbcTemplate`으로 PostgreSQL 원장의 `postings`에 분개를 기록한다. | 인증 선언과 DB 쓰기 위치를 확인하고, 재시도·취소 거래의 금액 및 분개 건수는 거래 식별자로 대사한다. |
| 계좌·이상거래·대출·가맹점 | Node.js, Fastify 5.4.0, Mongoose 8.12.1을 사용한다. 서비스별 MongoDB 컬렉션은 각각 `accounts`, `screenings`, `applications`, `merchants`다. | 계좌 조회와 심사·탐지 기록 쓰기를 구분하고, 각 API가 읽거나 쓰는 필드와 응답 범위를 검토한다. |
| 제휴 | Fastify 플러그인 `@meridian/account-access@1.0.0`이 계좌 조회 핸들러를 등록한다. 핸들러는 동의 서비스 응답에서 활성 여부와 대상 계좌를 확인한 뒤 계좌 서비스를 호출한다. | 배포된 플러그인 버전·구현 지문, 동의 거절 분기, 반환되는 계좌번호·잔액을 한 경로에서 확인한다. |

## 대표 거래와 외부 연계

- **이체** · `POST /v1/transfers`에서 이상거래 확인을 요청하고 `POST /internal/v1/ledger/entries`로 원장 반영을 요청한다. 알림은 `notification-service`를 통해 발송 사업자 `dispatch.example`로 전달한다. 이체 장애 분석 시 하나의 trace에서 원장 호출 결과와 알림 결과를 나누어 본다.
- **제휴 조회** · `GET /open-banking/v1/accounts/{accountId}`는 `x-consent-id`로 동의를 조회한 뒤 해당 계좌를 읽는다. 문의 대응 시 제휴사, 요청 시각, 동의 식별자와 조회 계좌를 대조하며 회신 자료에서는 계좌번호를 마스킹한다.
- **본인확인·카드 승인** · `identity-service`는 본인확인 기관 `identity-registry.example`에 검증을 요청하고, `card-service`는 `clearing.network.example`에 승인을 요청한다. 고객에서 게이트웨이까지의 수신 구간과 은행에서 외부 기관까지의 송신 구간은 각각 전송 방식과 필드를 확인한다.

## 배포 검증과 장애 조사

기준 배포는 `staging` 환경의 `bank-v1`이다. 원장 서비스는 소스 커밋과 CI·배포 JAR의 SHA-256을 대조하고 Spring Boot Actuator 매핑에서 등록된 메서드·경로를 확인한다. Node.js 서비스의 배포 근거는 빌드 ID와 OCI 매니페스트 지문을 같은 서비스의 배포 기록과 맞춘다. 제휴 계좌 조회는 여기에 플러그인 등록과 구현 지문까지 연결한다. 비교 분석에서는 원장 JAR 불일치와 제휴 라우트 부분 수집을 따로 표시한다. 부분 목록에서 빠진 경로는 미배포로 확정하지 않는다.

본인확인 API에서는 외부 HTTP 구간의 식별정보 전달 관측과 공식 명세 누락이 각각 남아 있다. 전자는 게이트웨이 전송 정책과 차단 후 재시험 기록으로, 후자는 명세 등록과 재분석 결과로 조치 여부를 확인한다. 서비스 간 trace는 요청 흐름의 증적이며 원장 금액 대사, 개인정보 파기, 고객별 인가 집행에는 해당 업무의 별도 증적이 필요하다.
