# Appendix – 기존 솔루션 비교 (Kong, Cloudflare WAF 추가)

조사일: 2026-12-16. 가격과 기능은 각 회사 공식 문서와 AWS Marketplace 기준.

## 1. 표 구성

열 순서는 **Kong → Cloudflare WAF → Akto → Traceable → Akamai → Salt → SADE**.
이렇게 두면 공통 기능 줄에서 오른쪽 5칸을 하나로 병합할 수 있다.

- Kong: Kong Konnect 단독 기준. Traceable 같은 외부 연동은 넣지 않음.
- Cloudflare WAF: Business 요금제의 WAF 단독 기준. API Shield(API 보안 추가 상품)는 넣지 않음.

| 비교 항목 | Kong | Cloudflare WAF | Akto | Traceable | Akamai | Salt Security | SADE |
|---|---|---|---|---|---|---|---|
| 공통 기능 | API 목록, 업무 도구 연동 | 업무 도구 연동 | API 인벤토리, 민감정보 식별, 미등록 API 확인, 업무 도구 연동 (5칸 병합) | | | | |
| 비용 | 연 $30,000<br>Enterprise, 서비스 10개 | 연 $2,400<br>Business | 연 $23,880<br>500 API | 연 $20,000<br>Discovery만, 250 API | 연 $150,000<br>Entry 패키지 | 연 $100,000<br>월 1,000만 호출 | $0<br>자체 설치 |
| 핵심 기능 | 트래픽 중계, 정책 적용 | 공격 차단 | API 테스트 | 런타임 탐지 | 보안 태세 관리 | 보안 태세 관리 | 코드, 명세, 로그 대조 |
| Flow 그래프 | 없음 | 없음 | API 의존 관계 | 분산 호출 흐름 | 운영 API ↔ 코드 | 민감정보 이동 | API → 서비스 → DB |
| 우선순위 판정 | 스코어카드 | 공격 점수 | 위험 점수 0~5 | 위험 점수 | 위험 점수 | 위험 점수 | 규칙 기반 P1~P5 |
| 조치 연결 | PagerDuty 담당자 | 차단 규칙, 알림 | Jira 티켓 | 이슈, 알림 | 티켓, 소유자 | 티켓, 워크플로 | 조치 문구, Slack DM |

각주 문구 (수정안):
> \*비용은 AWS Marketplace 연간 계약가 기준(2026.12 확인), Cloudflare는 공식 요금표 기준, 나머지는 각 제품 공식 문서 기준

## 2. Kong, Cloudflare 칸의 근거

### Kong Konnect
- **비용:** AWS Marketplace "Kong Konnect Enterprise" 12개월 $30,000 (서비스 10개, API 요청 1억 건, Business 지원).
- **API 목록:** 게이트웨이와 카탈로그에 등록한 API만 보인다. 게이트웨이를 거치지 않는 API는 모른다. 그래서 미등록 API 확인은 없음.
- **민감정보:** 직접 찾지 못한다. Kong은 Traceable 연동으로 이 기능을 채운다(단독 기준에서는 제외).
- **Flow:** 카탈로그에 "상·하위 의존 관계" 항목이 있으나, 그래프로 보여 주는지는 확인 못 함. 그래서 "없음".
- **우선순위:** 스코어카드(보안, 안정성, 개발 관례 준수 여부).
- **조치:** 카탈로그가 GitHub, PagerDuty와 연동(담당자 연결).

### Cloudflare WAF (Business)
- **비용:** 월 $200(연 결제), 월 결제면 $250. AWS Marketplace에서는 판매 목록을 찾지 못함.
- **API 목록:** 없음. API 목록 기능은 API Shield에 있고, API Shield는 Enterprise 계약의 추가 상품.
- **민감정보:** Business에는 없음. Enterprise에서만 응답 본문의 개인정보, 카드번호, 키를 탐지하며, 이 경우에도 기록만 하고 차단은 하지 않는다.
- **우선순위:** 요청마다 매기는 공격 점수(Business는 값 하나만 제공).
- **조치:** WAF 차단 규칙, 알림(이메일, 웹훅은 모든 요금제, PagerDuty는 Business 이상).

### 참고: API Shield까지 넣으면 WAAP
WAAP = WAF + API 보호 + 봇 관리 + DDoS 방어. Cloudflare에 API Shield를 더하면 WAAP 구성이 된다.
그러면 API 목록, 인증 누락 라벨, 민감정보 탐지, API 호출 순서 분석이 생기지만, 가격은 비공개 Enterprise 계약이다.
표의 Akamai도 원래 WAAP 업체라 겹치므로, 이번 표에서는 "WAF 단독"으로 넣었다.

## 3. Kong과 Traceable 관계
서로 다른 회사다. Kong은 API 게이트웨이 회사, Traceable은 API 보안 회사(2025년 Harness와 합병).
Kong 게이트웨이 트래픽을 Traceable로 보내는 연동이 있어서, Kong이 "Shadow API 찾기"를 내세울 때는 Traceable을 쓴다.

## 4. DB 테이블, 읽기·쓰기 추적은 우리만 하나?

아니다. 다만 "설치 없이 코드만으로 API마다 인증 + 민감정보 + 테이블 읽기·쓰기 + 로그 기반 Shadow·Zombie"를 한 화면에 묶는 상용 도구는 찾지 못했다.

| 도구 | 읽기/쓰기 구분 | 테이블 이름 | API와 연결 | 인증 여부 |
|---|---|---|---|---|
| Privado (코드) | 있음 (DB 종류별 Read/Write 규칙) | 문서에서 못 찾음 | API 목록과 DB 흐름이 따로 나옴 | 없음 |
| Datadog API 인벤토리 | 없음 | 없음 (DB 단위) | 있음 | 있음 |
| Datadog APM (실행 추적) | SQL 문장으로 알 수 있음 | 있음 (`db.sql.table`) | 추적 기록 안에서 | 해당 없음 |
| Dynatrace APM | 있음 (테이블별 추가·수정·삭제 집계) | 있음 | 서비스 단위 | 해당 없음 |
| Contrast | 없음 | 없음 (DB 연결만) | 일부 | 없음 |
| Relyance, ZeroPath, HoundDog | 확인 못 함 | 확인 못 함 | ZeroPath가 홍보함 | ZeroPath가 홍보함 |

주의할 점:
- **연구 도구:** Baylor 대학의 「Towards Security-Aware Microservices」(2023)가 코드에서 API마다 생성·읽기·수정·삭제를 뽑아 접근 권한을 판단한다(도구 `authz-flow-analysis`). 특허 문서를 쓸 때 선행 기술로 검토해야 한다.
- **APM:** Datadog, Dynatrace는 실행 중 SQL로 테이블과 읽기·쓰기를 안다. 다만 에이전트 설치가 필요하고, 인증이나 Shadow·Zombie 같은 보안 판정과 묶지 않는다.

발표 문구 추천:
> "설치 없이 코드만으로, API마다 인증 여부 + 민감정보 + DB 테이블 읽기·쓰기 + 로그 기반 Shadow·Zombie 판정을 한 화면에 연결한다."

"DB 추적은 우리만 한다"는 표현은 쓰지 않는다.

## 5. 로고 파일 (`logos/`)

공식 배포 파일에서 그대로 꺼냈다. 두 회사 모두 색, 모양 변경 금지.

| 파일 | 내용 | 출처 |
|---|---|---|
| `kong-logotype.svg`, `kong-logotype.png` | Kong 고릴라 + 글자, 밝은 배경용, 투명 | [Kong 브랜드 페이지](https://konghq.com/brand) 프레스 키트 |
| `kong-logomark.svg`, `kong-logomark.png` | Kong 고릴라 아이콘만, 투명 | 같은 프레스 키트 |
| `cloudflare-logo.png` | Cloudflare 구름 + 글자, 투명 (512×173) | [Cloudflare 프레스 키트](https://www.cloudflare.com/press-kit/) Company logos |
| `cloudflare-logo-white-bg.jpg` | 같은 로고, 흰 배경 (1277×431) | 같은 프레스 키트 |

표 머리글처럼 아이콘 + 이름 형태로 쓰려면 Kong은 `kong-logomark.svg`를 쓰고 옆에 "Kong"을 글자로 적으면 된다.
Cloudflare는 아이콘만 따로 주는 파일이 없어서 `cloudflare-logo.png` 전체를 쓰는 편이 안전하다.

## 출처
- [Kong Konnect Enterprise – AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-7zds3oxx3ntjy)
- [Kong Catalog Classic](https://developer.konghq.com/catalog-classic/)
- [Kong × Traceable 연동](https://konghq.com/resources/videos/service-catalog-with-traceable-ai)
- [Cloudflare 요금제](https://www.cloudflare.com/plans/network-cdn.md)
- [Cloudflare WAF](https://developers.cloudflare.com/waf/)
- [Cloudflare 민감정보 탐지](https://developers.cloudflare.com/waf/managed-rules/reference/sensitive-data-detection/)
- [Cloudflare 알림](https://developers.cloudflare.com/notifications/)
- [Cloudflare API Shield 요금제](https://developers.cloudflare.com/api-shield/plans)
- [Cloudflare API 위험 라벨](https://developers.cloudflare.com/changelog/2025-03-18-api-posture-management/)
- [Privado 저장소 싱크 규칙](https://docs.privado.ai/understanding-rules/sinks/storages)
- [Privado 데이터 흐름](https://docs.privado.ai/getting-started-with-privado/understanding-privado.json/data-flow)
- [Datadog API 엔드포인트](https://docs.datadoghq.com/security/application_security/api_posture/api_inventory/api_endpoints/)
- [Datadog DBM과 추적 연결](https://docs.datadoghq.com/database_monitoring/connect_dbm_and_apm/)
- [Dynatrace Top database statements](https://docs.dynatrace.com/docs/shortlink/top-database-statements)
- [Contrast 애플리케이션 동작](https://docs.contrastsecurity.com/en/application-behavior.html)
- [ZeroPath API 보안](https://zeropath.com/solutions/api-security)
- [Towards Security-Aware Microservices (2023)](https://www.scitepress.org/Documents/2023/117075)
- [Traceable 문서 (Harness)](https://developer.harness.io/web-application-and-api-protection/discovery/risk/sensitive-data)
