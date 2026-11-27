# SADE 개발 참여

설치와 사용법은 [README](README.md)를 봅니다. 이 문서는 SADE를 고치는 사람을 위한 안내입니다.

## 폴더 구조

```text
SADE/
├── compose.yaml, .env.example, sade.sh, sade.ps1, pyproject.toml (uv workspace), uv.lock
├── apps/
│   ├── frontend/          React 대시보드 (src/, scripts/, Dockerfile)
│   ├── backend/           FastAPI (src/sade_backend/, openapi.json)
│   ├── code-worker/       코드 스캔과 민감 판정 (scan/, analysis/route/, analysis/sensitive/)
│   └── analysis-worker/   로그 집계 (log_analysis/)와 매퍼 (mapping/)
├── libs/sade-common/      DB 연결, 설정, 필드와 경로 규칙 (앱이 함께 쓰는 코드)
├── db/                    postgres/migrations/, clickhouse/migrations/
├── deploy/                nginx/, vector/
└── packages/              sade-request-id-spring-boot
```

## 어디를 고치나

| 영역 | 폴더 |
|---|---|
| 1. 코드 및 명세 분석 | `apps/code-worker/src/sade_code_worker/scan/`, `analysis/route/` |
| 2. 민감정보 탐지 엔진 | `apps/code-worker/src/sade_code_worker/analysis/sensitive/` |
| 3. 로그 수집 | `deploy/vector/`, `db/clickhouse/` |
| 4. 로그 분석 | `apps/analysis-worker/src/sade_analysis_worker/log_analysis/` |
| 5. 매핑 및 통합 대시보드 | `apps/analysis-worker/src/sade_analysis_worker/mapping/` |
| 공통 | `compose.yaml`, `libs/`, `db/postgres/`, `deploy/nginx/`, `.github/` |

## 실행

Python은 [uv](https://docs.astral.sh/uv/)로 설치합니다.

```bash
uv sync --all-packages
```

화면은 `apps/frontend`에서 실행합니다.

```bash
npm ci
npm run dev        # http://localhost:8765, 가짜 API(MSW)로 뜹니다
npm run api-types  # apps/backend/openapi.json에서 화면 타입(src/api/schema.gen.ts)을 다시 만듭니다
```

매퍼는 분석 요청 때 analysis-worker가 자동으로 실행합니다. 입력 폴더로 직접 돌려 볼 때의 사용법은 [`mapping/__main__.py`](apps/analysis-worker/src/sade_analysis_worker/mapping/__main__.py)에 있습니다.

```bash
uv run python -m sade_analysis_worker.mapping <입력 폴더> --logs staging
```

## 작업 규칙

- 브랜치는 `main`에서 따고, PR로 `main`에 합칩니다.
- 앱끼리 import하지 않습니다. 함께 쓰는 코드는 `libs/sade-common`에만 둡니다.
- backend 응답을 바꾸면 `apps/backend/openapi.json`과 화면 타입(`npm run api-types`)을 같은 PR에 넣습니다.
- 의존성을 추가하면 그 앱의 `pyproject.toml`에 적고 `uv lock`으로 `uv.lock`을 갱신합니다.
- 고객 원본 값은 저장하지 않습니다. 로그, 오류, 응답에도 넣지 않습니다.

## 코드 스캔 API

code-worker는 GitHub의 고정 커밋을 읽어 `staging`에 Inventory, Flow, 서비스별 OpenAPI를 저장합니다. 화면(Connect > Source Code)과 같은 일을 API로 할 수 있습니다. 연결 토큰은 `SADE_SECRET_KEY`로 암호화해 저장합니다. 실행 중에 키를 바꾸면 이미 저장한 토큰을 읽을 수 없습니다.

1. `POST /api/v1/sources/code`에 `{ "provider": "github", "base_url": "https://github.com", "token": "..." }`를 보내 연결합니다. 응답에는 토큰이 없습니다.
2. `GET /api/v1/sources/code/{source_id}/repos`로 저장소와 브랜치를 조회합니다.
3. `POST /api/v1/sources/code/{source_id}/scans`에 `{ "repo": "owner/name", "branch": "main", "scan_root": null }`을 보내 `job_id`, `scan_id`를 받습니다.
4. `GET /api/v1/jobs/{job_id}`로 작업 상태를, `GET /api/v1/sources/code/scans/{scan_id}`로 산출물 상태를 봅니다. JSON 원본은 `/api/v1/sources/code/scans/{scan_id}/artifacts/code_inventory`, `code_flow`, `openapi/{service}`에서 읽습니다.

`done` 작업의 산출물은 `scan.status`가 `completed` 또는 `partial`입니다. `failed`면 실패 원인을 담은 JSON 두 개를 저장하고 민감정보 분류 작업을 등록하지 않습니다. 생성 OpenAPI는 `GET /api/v1/specs`에도 `source=generated`로 보입니다.
