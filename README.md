<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/logo-dark.png">
    <img alt="SADE" src=".github/assets/logo-light.png" width="110">
  </picture>
  <h1>SADE</h1>
  <p><b>API 식별 및 흐름 추적 도구</b></p>
</div>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3B82F6?style=flat-square"></a>
<img src="https://img.shields.io/badge/Docker_Compose-2496ED?style=flat-square&logo=docker&logoColor=white">
<img src="https://img.shields.io/badge/Spring_Boot-6DB33F?style=flat-square&logo=springboot&logoColor=white">
<img src="https://img.shields.io/badge/Express-404D59?style=flat-square&logo=express&logoColor=white">
<img src="https://img.shields.io/badge/NestJS-E0234E?style=flat-square&logo=nestjs&logoColor=white">
<img src="https://img.shields.io/badge/Fastify-202020?style=flat-square&logo=fastify&logoColor=white">
<img src="https://img.shields.io/badge/OpenAPI_3-6BA539?style=flat-square&logo=openapiinitiative&logoColor=white">
</p>

<p align="center">
  <a href="#시작하기">시작하기</a> &nbsp;|&nbsp;
  <a href="#주요-기능">주요 기능</a> &nbsp;|&nbsp;
  <a href="#데이터-처리">데이터 처리</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">기여하기</a> &nbsp;|&nbsp;
  <a href="SECURITY.md">보안 제보</a>
</p>

<p align="center">
<img src=".github/assets/overview.gif" alt="SADE 개요: 소스 코드, OpenAPI 명세, 실제 호출 로그를 합쳐 API 목록과 Shadow 탐지, 위험 탐지와 우선순위, 호출 흐름과 조치" width="880">
</p>

SADE는 소스 코드, API 명세, 로그를 비교해 운영 중인 API를 하나의 목록으로 만듭니다. 명세에 없는 API, 호출되지 않는 API, 외부에 노출된 API가 함께 표시됩니다.

- **보안 담당자**: 목록에 없는 API부터 확인
- **개발자**: 수정 전 호출하는 곳과 DB 테이블 확인
- **점검팀, AI 도구**: 우선순위와 코드 위치로 점검 대상 선정

## 주요 기능

| 질문 | SADE |
|---|---|
| 우리 회사에 API가 몇 개 있는지 알고 계신가요? | 코드, 명세, 로그에서 찾은 API를 한 목록으로 정리 |
| API 명세가 항상 최신으로 관리되고 있나요? | 명세에 없는 API(Shadow), 호출이 없는 API 표시 |
| 외부에서 호출되는 API가 어떤 것인지 알고 계신가요? | 출발지 IP, 게이트웨이, 명세의 서버 주소로 외부 노출 판정 |
| 개인정보를 주고받는 API가 어떤 것인지 알고 계신가요? | 요청, 응답 필드의 개인정보 유형(이메일, 전화번호 등) 표시 |
| 이 API가 어떤 서비스와 DB 테이블에 닿는지 알고 계신가요? | API에서 서비스, DB 테이블, 외부까지 Flow로 표시 |
| 같은 테이블을 다루는 API가 몇 개인지 알고 계신가요? | 테이블 하나에 닿는 API를 모두 표시 |
| 어떤 API부터 점검해야 하는지 알고 계신가요? | 외부 노출, 인증, 개인정보 근거로 우선순위(P1~P4)를 매기고, 목록과 코드 위치를 API와 엑셀로 제공 |
| 문제가 있는 API를 어떻게 조치해야 하는지 알고 계신가요? | 점검 항목마다 조치 방법과 근거(안전성 기준, ISMS-P) 제공. 담당자에게 보낼 조치 요청 문구 복사, AI에게 묻기로 설명 |

<details>
<summary><b>실제 화면 보기</b></summary>
<br>
<p align="center">
<img src=".github/assets/inventory.png" alt="SADE API 인벤토리" width="880">
</p>
<p align="center">
<sub>① 명세에 없는데 호출되는 API (Shadow) &nbsp; ② 명세에는 있는데 호출이 없는 API &nbsp; ③ 외부에서 호출되는 API</sub>
</p>
</details>

## 시작하기

Docker와 Docker Compose가 필요합니다.

```bash
git clone https://github.com/BoB-15th-SADE/sade-api.git
cd sade-api
./sade.sh          # Windows는 .\sade.cmd
```

https://localhost:8443 에 접속한 뒤 Connect 메뉴에서 자료를 연결합니다. 셋 중 하나만 있어도 시작할 수 있습니다.

| 자료 | 지원 범위 |
|---|---|
| 소스 코드 | GitHub 저장소 (Spring Boot, Node.js Express, NestJS, Fastify) |
| API 명세 | OpenAPI 3.0, 3.1 |
| 로그 | CSV, syslog, Kafka |

인터넷이 안 되는 서버에는 `./sade.sh bundle <버전>`으로 설치 파일을 만든 뒤, 서버에서 `./sade.sh load`로 설치합니다.

### SADE Red AI에서 권한 점검하기

1. 오른쪽 아래 SADE 버튼에서 **SADE Red AI**를 선택합니다. 점검 설정에서 **로컬 주문 샘플 → 인가 → 본인 주문만 조회**를 고릅니다.
2. **회원 A**는 샘플 주문을 볼 수 있고 **회원 B**는 접근이 거부되어야 합니다. 역할을 고르고 기대 결과를 확인한 뒤 실행합니다. 한 번 누르면 등록된 샘플 서비스로 GET 요청 한 건을 보냅니다.
3. **실행 결과**에서 HTTP 상태, 기대 결과와 실제 관측을 비교합니다. 인벤토리 상세에서도 해당 API의 기록을 열 수 있습니다. [Akto와 SADE의 점검 방식](docs/red-testing.md)에 적용 범위를 정리했습니다.

팀의 로컬 테스트 API를 연결하려면 백엔드에 테스트 목록을 `/etc/sade/red-checks.json`으로 읽기 전용 마운트하고 역할별 테스트 토큰을 `SADE_RED_QA_*` 환경 변수로 전달합니다. 목록은 서비스 이름, 메서드, 경로로 인벤토리와 연결됩니다. 결과 설명은 기본으로 로컬에서 제공됩니다. 등록한 Gemini 키의 프로젝트가 무료 등급임을 확인한 경우 `SADE_RED_AI_FREE_PROJECT_CONFIRMED=1`을 설정하고 백엔드를 다시 시작하면 무료 전용 모드에서 Gemini 설명을 사용할 수 있습니다.

## 데이터 처리

- 모든 분석은 설치한 서버 안에서 처리합니다.
- 로그 값은 저장하지 않고 `<string>`, `<integer>` 같은 타입만 남깁니다.
- 로그인 기능이 없어 기본 설정에서는 설치한 서버(`127.0.0.1`)에서만 접속할 수 있습니다. 변경은 [`.env.example`](.env.example)을 참고하세요.

## 기여하기

- 버그 제보와 PR을 환영합니다. 개발 환경은 [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요.
- 보안 취약점은 이슈 대신 [SECURITY.md](SECURITY.md)의 방법으로 제보해 주세요.

## 라이선스

[MIT](LICENSE). 고지 사항은 [NOTICE](NOTICE)를 참고하세요.

---

<p align="center">
<sub>Copyright Ⓒ 2026 SADE Team</sub><br>
<sub>본 소스는 한국인터넷진흥원(KISA)이 주관하는 「차세대 보안리더 양성 프로그램(Best of the Best, BoB)」의 지원을 받아 수행된 결과물입니다.</sub><br>
<sub>Developed with support from the Best of the Best (BoB) Program administered by the Korea Internet & Security Agency (KISA).</sub>
</p>
