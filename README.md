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
<img src="https://img.shields.io/badge/Next.js-000000?style=flat-square&logo=nextdotjs&logoColor=white">
<img src="https://img.shields.io/badge/Kotlin-7F52FF?style=flat-square&logo=kotlin&logoColor=white">
<img src="https://img.shields.io/badge/PHP-777BB4?style=flat-square&logo=php&logoColor=white">
<img src="https://img.shields.io/badge/OpenAPI_3-6BA539?style=flat-square&logo=openapiinitiative&logoColor=white">
</p>

<p align="center">
  <a href="#시작하기">시작하기</a> &nbsp;|&nbsp;
  <a href="#주요-기능">주요 기능</a> &nbsp;|&nbsp;
  <a href="#지원-범위">지원 범위</a> &nbsp;|&nbsp;
  <a href="#폴더-구조">폴더 구조</a> &nbsp;|&nbsp;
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
| 외부에서 호출되는 API가 어떤 것인지 알고 계신가요? | 로그의 출발지 IP와 코드 및 설정의 게이트웨이 라우트로 외부 노출 판정. 명세 서버 주소만 있으면 공개 여부는 알 수 없음 |
| 개인정보를 주고받는 API가 어떤 것인지 알고 계신가요? | 요청, 응답 필드의 개인정보 유형(이메일, 전화번호 등) 표시 |
| 이 API가 어떤 서비스와 DB 테이블에 닿는지 알고 계신가요? | API에서 서비스, DB 테이블, 외부까지 Flow로 표시 |
| 같은 테이블을 다루는 API가 몇 개인지 알고 계신가요? | 테이블 하나에 닿는 API를 모두 표시 |
| 어떤 API부터 점검해야 하는지 알고 계신가요? | 전송 관측, 민감 데이터와 쓰기, 외부 도달, 인증 및 명세 근거로 관리 우선순위(P1~P5)를 판정하고 API와 엑셀로 근거 제공 |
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

| 자료 | 연결 방법 |
|---|---|
| 소스 코드 | GitHub 저장소, zip 파일 또는 폴더 업로드 |
| API 명세 | OpenAPI 3.0, 3.1 JSON 업로드 또는 내부 주소에서 가져오기 |
| 로그 | CSV 업로드, syslog(TLS), Kafka, [로그 파일 업로드 및 대용량 설정](docs/log-pipeline-performance.md) |

지원하는 프레임워크와 형식은 [지원 범위](#지원-범위)를 참고하세요.

인터넷이 안 되는 서버에는 `./sade.sh bundle <버전>`으로 설치 파일을 만든 뒤, 서버에서 `./sade.sh load`로 설치합니다.

## 알림 연동 설정

**SADE AI → Configuration(설정) → 알림 연동**에서 Bot Token, 담당자 매핑 JSON, SADE 접속 주소를
등록하고 자동 알림을 켜면, 새로운 P1의 판정 근거와 기존 점검 항목의 조치 안내를 담당자에게 Slack DM으로
보냅니다. 현재 전송기는 Slack을 지원하며 다른 메신저 전송기를 추가할 수 있는 공통 구조입니다.
LLM은 사용하지 않습니다. JSON 예시와 API, 발송 조건은
[알림 연동 안내](docs/contracts/notification-settings.md)를 참고하세요.

## 지원 범위

### 소스 코드 프레임워크

● 지원 &nbsp; ◐ 일부 지원 &nbsp; — 미지원

| 프레임워크 | API 식별 | 요청 파라미터 | 응답 필드 | 인증 필요 여부 | 개인정보 필드 | 개인정보 흐름 | DB 접근 |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Spring Boot (Java) | ● | ● | ● | ● | ● | ● | ● |
| Spring Boot (Kotlin) | ● | ● | ● | ● | ● | ◐ | ● |
| Express | ● | ● | ● | ◐ | ● | ● | ● |
| NestJS | ● | ● | ● | ◐ | ● | ● | ● |
| Fastify | ● | ● | ● | ● | ● | ● | ● |
| Next.js | ◐ | ◐ | ◐ | ● | ◐ | ◐ | ● |
| Laravel | ● | ● | ◐ | ◐ | ● | ● | ● |
| Symfony | ● | ● | ◐ | ◐ | ● | ● | ● |
| Slim 4 | ● | ● | ◐ | ◐ | ● | ● | ◐ |
| PHP (프레임워크 없음) | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ |
| FastAPI (Python) | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ | — |

- **인증 필요 여부**
  - ●: 코드의 인증 검사를 읽어 "인증 필요", "인증 없음", "모름"을 판정합니다.
  - ◐: 인증 미들웨어, 데코레이터, 어노테이션 같은 선언만 표시하고 직접 판정하지는 않습니다.
  - 근거가 부족하면 "인증 없음"이 아니라 "모름"으로 둡니다.

Rust: reqwest 외부 호출 ◐

### 명세와 로그

| 자료 | 형식 |
|---|---|
| API 명세 | OpenAPI 3.0, 3.1 JSON (Swagger 2.0과 외부 `$ref`는 미지원, 하나로 묶은 파일을 올려 주세요) |
| 로그 | CSV, syslog(TLS 6514), Kafka, JSON 액세스 로그(Caddy, Traefik 등), nginx 및 Apache 액세스 로그 |
| 게이트웨이 설정 | Spring Cloud Gateway, Zuul, nginx `location`, Kong 선언 파일, Kubernetes Ingress, Gateway API `HTTPRoute` |

## 폴더 구조

```text
sade-api/
├── apps/
│   ├── frontend/          # 대시보드 (React, Vite)
│   ├── backend/           # API 서버 (FastAPI): 자료 연결, 업로드, 결과 조회, AI 채팅
│   ├── code-worker/       # 코드 스캐너 (Spring Boot, Node.js, PHP, 게이트웨이 설정)와 개인정보 필드 분석
│   └── analysis-worker/   # 코드, 명세, 로그를 합쳐 API 목록, Flow, 우선순위 생성
├── libs/sade-common/      # 공용 Python 코드 (DB 테이블, 개인정보 규칙, 스키마 처리)
├── packages/              # Spring Boot용 요청 ID 라이브러리
├── db/                    # PostgreSQL, ClickHouse 마이그레이션
├── deploy/
│   ├── nginx/             # TLS와 리버스 프록시 설정
│   ├── vector/            # 로그 수집 파이프라인 (Vector)
│   ├── integrations/      # CI에서 빌드 근거를 모으는 도구 (Spring, Node.js)
│   └── scripts/           # 인증서와 hosts 설정 도구
├── docs/contracts/        # 코드, 로그, 결과 데이터의 JSON 스키마
├── fixtures/              # 예제 로그와 개인정보 판정 사례
├── tests/                 # 스캐너 테스트
├── compose.yaml           # 전체 스택 (Docker Compose)
├── compose.images.yaml    # 빌드된 이미지를 받아 실행할 때
├── compose.bundle.yaml    # 인터넷 없는 서버에 설치할 때
└── sade.sh / sade.cmd     # 설치와 실행 스크립트 (Windows는 sade.cmd)
```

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
