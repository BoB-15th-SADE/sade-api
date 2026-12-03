# SADE 공개 금융 데모 운영

가상 은행 Meridian의 기본 분석은 `run-public-bank-v1`이다. 제품의 CodeScan, 민감정보 분류기와 매퍼가 코드·명세·합성 로그를 처리한다. 방문자는 기존 SADE 대시보드에서 8개 업무 영역, 15개 업무 서비스의 고유 API 1,054개를 탐색한다. 업무 모델은 [BIAN](https://bian.org/deliverables/service-landscape/)과 [Open Banking](https://standards.openbanking.org.uk/api-specifications/latest/)의 공개 자료를 참고했다.

## 배포와 복원

`deploy/public-bank/dataset/`에 18765 데모에 사용한 금융 데이터를 고정했다. `native.json.gz`에는 서비스별 스캔·명세·분류·배포 근거와 합성 로그가, `bank.json.gz`에는 방문자가 조회하는 금융 데모 데이터가 들어 있다. 이미지 빌드 시 두 파일의 압축을 풀고 `SHA256SUMS`와 대조한다. 초기화 단계가 이 입력을 날짜별로 매핑해 분석 이력과 최신 Inventory를 복원한다.

배포 묶음을 풀고 최상위 디렉터리에서 실행한다. Docker Compose와 Linux AMD64 컨테이너 환경이 필요하다.

```sh
docker load -i sade-public-bank-v3.tar
docker compose -f deploy/public-bank/compose.yaml up -d --no-build
docker compose -f deploy/public-bank/compose.yaml ps -a
```

소스에서 빌드할 때는 마지막 실행 옵션을 `--build`로 바꾼다. 최초 실행 시 전용 PostgreSQL과 ClickHouse를 준비하고 일회성 `seed`가 기본 분석, 분류 진행 이력과 배포 비교 분석을 설치한다. `seed` 종료 코드 0과 `dashboard`의 healthy 상태를 확인한다. 기본 주소는 [18765 대시보드](http://127.0.0.1:18765/#/overview)다. HTTPS 프록시는 해당 루프백 포트로 보내며 외부에서 DB 포트를 열 필요가 없다. `SADE_DEMO_PORT`로 호스트 포트를 바꿀 수 있다.

같은 Compose 프로젝트명과 볼륨으로 재시작하면 분석과 채팅 한도 카운터를 유지한다. 새 프로젝트명과 빈 전용 볼륨으로 실행하면 이미지에 포함된 고정 입력으로 같은 기본 분석과 대표 링크를 복원한다. 기존 SADE 운영 DB를 연결하지 않는다. 스캐너 결과, 공식 명세, 근거 및 run별 판정은 PostgreSQL에, 합성 이벤트는 ClickHouse에 저장한다. 초기화는 공개 HTTP에서 호출할 수 없다.

데모 v3는 보강한 원본을 전용 PostgreSQL·ClickHouse 볼륨에 설치한다. 이전 데이터 볼륨은 보관하고 채팅 한도 볼륨을 재사용한다. 각 서비스에는 가상의 담당 팀과 개인 담당자를 연결한다.

## 제품 화면에서 확인

| 화면 | 확인 방법 |
| --- | --- |
| [Overview](http://127.0.0.1:18765/#/overview) · [Inventory](http://127.0.0.1:18765/#/inventory) | 전체 1,054개와 등급별 집계를 확인한다. 우선순위 필터에서 같은 분석의 상세를 열고 출처와 판정 이유를 확인한다. |
| [Flows](http://127.0.0.1:18765/#/flows) | 이체 서비스에서 요청 경로를 열어 합성 로그의 게이트웨이·이상거래·원장·알림 구간을 확인한다. API 중심 보기에서 정적 근거와 관측을 각각 확인한다. |
| [Source Code](http://127.0.0.1:18765/#/code) | 원장·제휴 서비스의 스캔 상세에서 CI/CD 근거를 조회한다. 기본 run의 일치 사례와 이전 스캔의 불일치·부분 수집 사례는 가상 배포 영수증으로 구성했다. |
| [Assessment](http://127.0.0.1:18765/#/assessments) | 본인확인 요청의 중요정보 점검을 펼쳐 API별 근거와 프레임워크 조치 내용을 확인한다. |
| [Configuration](http://127.0.0.1:18765/#/ai-configuration) | 금융 업무·인프라 설명과 서버가 제공하는 모델 연결 상태를 조회한다. |

원본 API에서 기본 분석을 확인하려면 `GET /api/v1/overview/assets`의 `run.run_id`, `counts.apis`와 `GET /api/v1/apis`를 대조한다. 합성 관측 기간은 2026-11-23 09:00–11:00 UTC다. 11월 23~26일의 API 자산은 서비스 수집 범위에 따라 730 → 770 → 806 → 1,054개로 늘어난다. 마지막 날 대출 140개, 가맹점 60개, 정산 48개가 추가된다. 각 지표는 해당 날짜에 저장된 Inventory에서 집계한다. 배포 비교 분석 `run-public-bank-compare-v1`은 이 시계열에서 제외한다.

## 공개 권한과 AI 연결

외부 요청은 공개 조회 허용 목록과 `POST /api/v1/demo/chat`만 통과한다. 방문자는 제품 양식에서 연동·설정·삭제 절차를 체험할 수 있다. 최종 제출 시 서버가 403을 반환하고 GitHub 설치 링크를 안내한다. 체험 입력값과 파일은 전송하지 않는다. 사용자는 라우트를 직접 호출해도 업로드·스캔·설정·점검·삭제를 할 수 없다. 공개 프로세스에는 조회 전용 DB 계정이 제공된다. 운영자가 연결한 모델은 현재 분석과 선택한 API 또는 점검의 공개 근거만 받는다. 방문자 간 공유 대화 이력은 저장하지 않는다.

팀 토큰이 없는 기본 설정에서 채팅은 연결 대기 상태다. 운영자는 서버에서 `SADE_DEMO_AI_PROVIDER`와 `SADE_DEMO_AI_MODEL`을 선택하고, 저장소 밖 토큰 파일을 `SADE_DEMO_SECRET_PATH`에 지정한다.

```sh
docker compose -f deploy/public-bank/compose.yaml -f deploy/public-bank/compose.secret.yaml up -d --no-build
```

시크릿 관리 시스템에서 `SADE_DEMO_AI_TOKEN`을 직접 주입할 수도 있다. 키는 프런트엔드 빌드나 배포 묶음에 포함하지 않는다. `SADE_AI_FREE_ONLY` 기본값은 1이다. 운영자는 토큰을 연결한 후 대표 API에서 실제 모델 답변을 확인한다. 토큰 없이 수행한 모의 테스트와 별도다.

기본 제한은 질문 800자, 연결 주소당 분당 5회, 전체 일 200회, 동시 3회, 응답 대기 25초다. Compose에서 각각 `SADE_DEMO_QUESTION_CHARS`, `SADE_DEMO_QUESTIONS_PER_MINUTE`, `SADE_DEMO_QUESTIONS_PER_DAY`, `SADE_DEMO_PARALLEL_ANSWERS`, `SADE_DEMO_ANSWER_TIMEOUT_SECONDS`로 조정한다. 역방향 프록시를 사용하면 같은 프록시 뒤의 방문자들은 연결 주소 한도를 공유한다.
