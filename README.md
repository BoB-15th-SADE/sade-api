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
| 외부에서 호출되는 API가 어떤 것인지 알고 계신가요? | 로그의 출발지 IP와 코드·설정의 게이트웨이 라우트로 외부 노출 판정. 명세 서버 주소만 있으면 공개 여부는 알 수 없음 |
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

| 자료 | 지원 범위 |
|---|---|
| 소스 코드 | GitHub 저장소 (Spring Boot, Node.js Express, NestJS, Fastify, PHP Laravel, Symfony, Slim) |
| API 명세 | OpenAPI 3.0, 3.1 |
| 로그 | CSV, syslog, Kafka |

인터넷이 안 되는 서버에는 `./sade.sh bundle <버전>`으로 설치 파일을 만든 뒤, 서버에서 `./sade.sh load`로 설치합니다.

### 저장소 스캔 옵션

Source Code → Repositories에서 저장소와 브랜치를 선택하고 바로 스캔하면 Spring 프로필을 자동으로 감지하고 저장소의 `sade-routing.yml`을 사용합니다.

- 다른 Gateway 설정을 한 번만 사용하려면 저장소 행의 **스캔 옵션**에서 이름, 종류, 저장소 기준 파일 경로 또는 패턴을 입력하세요. **설정 파일 확인**에서 파일과 커밋을 확인하고 적용하면 해당 커밋을 스캔합니다. 이때 입력한 선언이 이번 스캔의 `sade-routing.yml`을 대체합니다.
- Spring 프로필은 서비스별로 선택하거나 직접 입력할 수 있습니다. 그룹 멤버를 목록에도 직접 지정한 경우 SADE는 목록의 순서를 유지합니다. 이때 Spring Boot 런타임이 그룹을 확장한 순서와 차이가 날 수 있습니다. Gateway의 배포 환경은 별도로 지정합니다.
- 프로필 후보는 선택한 애플리케이션 저장소의 커밋에서 조회합니다. 별도 설정 저장소나 배포 환경에만 있는 프로필은 직접 입력할 수 있습니다.
- 자동 감지도 중첩 그룹과 목록형 그룹을 펼치며 적용 순서를 결과에 기록합니다. 같은 그룹의 YAML과 properties 선언이 충돌하면 해당 그룹을 미확인으로 남깁니다. 새 스캔은 라우팅 설정의 출처도 기록합니다.
- 스캔 상세에서 적용된 프로필과 라우팅 설정 출처를 확인하고, Route maps에서 규칙의 원본 파일과 전달 경로를 확인할 수 있습니다. 반복 사용할 라우팅 설정은 저장소의 `sade-routing.yml`에 기록하세요.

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
