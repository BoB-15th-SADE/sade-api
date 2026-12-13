# GitHub Actions에서 SADE 연결하기

## YAML 한 파일로 시작하기

SADE의 **Source Code → Generate CI workflow**에서 저장소와 브랜치를 선택해 내려받은 YAML을 앱 저장소의 `.github/workflows/sade-cicd.yml`에 추가합니다. [정적 예제](sade-cicd.yml)는 하위 Spring Boot Maven 서비스가 있는 저장소용입니다. 예제의 `main`을 대상 브랜치로 바꿉니다.

공용 워크플로는 푸시한 SHA를 체크아웃합니다. Spring Boot Maven은 POM에서 모듈과 JDK를 확인하고, 필요한 경우 러너에서 `sade-ci` 프로필을 준비합니다. npm은 `package-lock.json`으로 설치한 뒤 프로젝트의 빌드 스크립트와 패키징을 실행합니다. 대상이 모호하면 같은 YAML의 `with`에 `module: cart`나 `build-tool: maven`을 지정합니다. JDK와 Node.js 버전은 각각 `java-version`과 `node-version`으로 바꿀 수 있습니다.

인덱스 모드에서 기존 `sade-ci` 프로필로 컴파일러 보고서를 만들지 못하면 SADE는 활성화된 Maven 설정을 읽습니다. 빠진 플러그인이나 컴파일러 인자가 있으면 Actions 로그에 대상 모듈과 함께 표시합니다.

인덱스 모드는 모듈별 보고서와 인덱스를 각각 올립니다. 일반 워크플로는 보고서를 `sade-code-evidence` 하나로 올립니다. 생성된 Maven YAML에서 빌드와 배포를 연결하려면 아래 배포 설정을 추가합니다.

## 같은 YAML에서 Maven 빌드와 배포 이어서 실행하기

`SADE_DEPLOY_SCRIPT`에 저장소에 있는 회사 배포 스크립트 경로를 등록합니다. 배포 러너에서 CI가 만든 JAR을 사용합니다. 스크립트는 배포 완료와 준비 상태를 확인한 뒤 `$GITHUB_OUTPUT`에 **실행 중인 컨테이너에서 확보한 JAR 경로**를 `jar`, **내부 Actuator 주소**를 `mappings-url`로 남깁니다. 인증이 필요하면 `SADE_MAPPINGS_AUTHORIZATION`을 이후 단계에 전달합니다.

같은 실행에서 CI 근거를 먼저 업로드하고, 배포 성공 뒤 그 아티팩트 ID로 CD 근거를 연결해 **스캔을 한 번** 요청합니다. `SADE_DEPLOY_SCRIPT`가 비어 있으면 CI 빌드와 스캔을 실행합니다.

| Variable | 값 |
|---|---|
| `SADE_DEPLOY_SCRIPT` | 저장소에 커밋된 배포 스크립트 경로 |
| `SADE_CICD_MODULE` | 배포할 Maven 모듈 경로. 루트 단일 프로젝트는 `.` |
| `SADE_SERVICE` | CodeScan의 서비스 이름 |
| `SADE_DEPLOY_RUNNER` | 배포 대상과 SADE에 접근할 러너 라벨 |
| `SADE_DEPLOY_ENVIRONMENT` | 배포 승인에 쓰는 GitHub Environment 이름. 기본값은 `staging` |

재사용 워크플로를 직접 호출하는 경우 같은 값을 `deploy-script`, `module`, `service`, `deploy-runner`, `deployment-environment` 입력으로 전달할 수 있습니다. npm은 생성 YAML에서 CI를 실행하고, 배포 근거는 기존 배포 Job에 아래 CD 단계를 붙여 보냅니다.

## 멀티 모듈 Maven에서 빌드 근거 재사용하기

하위 Spring Boot Maven 서비스가 있는 저장소의 생성 YAML에는 이미 `maven-index-tool-ref`가 들어 있습니다. `.github/sade-build-index.yml`을 사용하던 저장소에서는 같은 브랜치의 기존 SADE 워크플로를 생성 YAML로 교체합니다. 첫 실행에는 Maven 서비스 모듈을 모두 빌드합니다. 다음 실행부터는 같은 브랜치에서 모듈·공용 입력·도구 버전이 일치하는 근거를 재사용하고, 적합한 아티팩트가 없거나 만료된 모듈만 빌드합니다.

재사용 여부는 Git에 기록된 빌드 입력과 워크플로 설정으로 판단합니다. 외부 Maven 의존성 버전은 고정하세요. 워크플로를 직접 호출할 때는 같은 SADE 커밋 SHA를 `maven-index-tool-ref`에 지정합니다.

```yaml
sade:
  uses: BoB-15th-SADE/sade-api/.github/workflows/sade-cicd.yml@<SADE_COMMIT_SHA>
  permissions:
    actions: read
    contents: read
    packages: read
  with:
    maven-index-tool-ref: '<SADE_COMMIT_SHA>'
    server: ${{ vars.SADE_URL }}
    source-id: ${{ vars.SADE_SOURCE_ID }}
  secrets:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
```

배포를 연결하려면 `module`, `service`, `deploy-script`, `deploy-runner`도 지정합니다. 대상 모듈을 새로 빌드하면 배포 러너가 같은 JAR을 검증해 복원한 뒤 배포 스크립트를 실행합니다. 대상 모듈이 다른 실행의 근거를 재사용하면 빌드 근거로 스캔합니다. 기존 CD Job에서 Action을 호출할 때는 이 워크플로의 `ci-index-id` 출력을 `phase: cd`와 함께 전달할 수 있습니다.

### 여러 서비스의 배포 근거 수집하기

기본 통합 릴리스로 만든 생성 YAML에는 `deploy-targets` 입력이 이미 들어 있습니다. SADE 서버에서 `SADE_CI_TOOL_REF`를 바꿔 쓰는 경우에는 `SADE_CI_MULTI_DEPLOY_TOOL_REF`에 `deploy-targets`를 지원하는 배포된 SADE 커밋의 전체 SHA를 지정합니다. 지정하지 않으면 단일 배포 대상 입력만 생성합니다. 생성 YAML을 앱 저장소에 추가하고 **Settings → Secrets and variables → Actions → Variables**의 `SADE_DEPLOY_TARGETS`에 배포할 모듈, 서비스, 스크립트의 JSON 목록을 등록합니다. 재사용 워크플로를 직접 호출하는 경우 같은 목록을 `deploy-targets`로 전달합니다.

```json
[
  {"module":"orders","service":"orders","script":"scripts/deploy.sh"},
  {"module":"inventory","service":"inventory","script":"scripts/deploy.sh"}
]
```

모듈과 서비스 이름은 목록에서 각각 유일해야 하며, 스크립트는 앱 저장소에 커밋된 파일이어야 합니다. 배포 대상 목록을 사용하는 경우 `SADE_CICD_MODULE`, `SADE_SERVICE`, `SADE_DEPLOY_SCRIPT`는 비워 둡니다. 공통 배포 러너와 환경은 `SADE_DEPLOY_RUNNER`와 `SADE_DEPLOY_ENVIRONMENT`로 지정합니다.

현재 실행에서 빌드한 대상만 목록 순서로 배포합니다. 각 스크립트는 `SADE_MODULE`, `SADE_SERVICE`, `SADE_EVIDENCE_DIRECTORY`를 받아 해당 서비스에 CI JAR을 배포한 후 `jar`와 `mappings-url`을 `$GITHUB_OUTPUT`에 한 줄씩 기록합니다. Actuator에 인증이 필요하면 `SADE_MAPPINGS_AUTHORIZATION`을 `$GITHUB_ENV`에 한 줄로 기록합니다. 성공한 서비스들의 보고서는 `sade-deploy-evidence` 아티팩트 하나에 담고, 스캔 한 번에서 서비스별 JAR 일치 여부와 등록 API를 확인합니다. 배포 또는 수집 실패는 Actions 로그에 서비스 이름과 함께 표시합니다.

## 기존 빌드에 Action 추가하기

빌드 Job의 `steps:` 아래에서 산출물이 만들어진 직후 호출합니다. 아래 예제는 같은 컴파일에서 만든 실행 JAR과 `sade-ci-input.json`을 넘깁니다. 빌드에서 컴파일러 기록을 생성하지 않는 경우에는 `compiler-input` 줄을 빼면 JAR 근거를 수집합니다.

```yaml
- uses: BoB-15th-SADE/sade-api/.github/actions/sade-action@6bdbe998f2b1b99cea0bbceca76bd251d3775516
  with:
    jar: target/app.jar
    compiler-input: target/sade-ci-input.json
    service: orders
    server: ${{ vars.SADE_URL }}
    source-id: ${{ vars.SADE_SOURCE_ID }}
    ca-cert: ${{ vars.SADE_CA_CERT }}
  env:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
```

npm 패키지는 `jar` 대신 `artifact-file`을 사용합니다. 이미지 근거에는 게시한 OCI 매니페스트의 `digest`를 넘길 수 있습니다.

기존 빌드 Job과 SADE Job을 분리한다면 `build` Job의 끝에서 두 파일을 같은 아티팩트로 업로드합니다.

```yaml
- uses: actions/upload-artifact@v4
  with:
    name: app-build
    path: |
      target/app.jar
      target/sade-ci-input.json
    if-no-files-found: error
```

같은 YAML의 `jobs:` 아래에 SADE Job을 추가하고, 아티팩트 안에서 두 파일의 상대 경로를 지정합니다.

```yaml
sade:
  needs: build
  uses: BoB-15th-SADE/sade-api/.github/workflows/sade-cicd.yml@6bdbe998f2b1b99cea0bbceca76bd251d3775516
  permissions:
    actions: read
    contents: read
    packages: read
  with:
    build-artifact: app-build
    jar: app.jar
    compiler-input: sade-ci-input.json
    service: orders
    server: ${{ vars.SADE_URL }}
    source-id: ${{ vars.SADE_SOURCE_ID }}
    scan-runner: ${{ vars.SADE_SCAN_RUNNER || 'ubuntu-latest' }}
    ca-cert: ${{ vars.SADE_CA_CERT }}
  secrets:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
```

Action은 컴파일러 기록의 저장소, 브랜치, 커밋, JAR SHA-256을 대조합니다. 같은 빌드에서 만든 두 파일을 그대로 전달하세요.

## 권한과 접속 설정

회사 앱 저장소의 **Settings → Secrets and variables → Actions**에서 설정합니다.

| 구분 | 이름 | 값 |
|---|---|---|
| Variable | `SADE_URL` | 스캔 러너에서 접근할 수 있는 SADE HTTPS 주소 |
| Variable | `SADE_SOURCE_ID` | SADE에 등록한 GitHub 연결 ID |
| Secret | `SADE_CODE_SCAN_API_TOKEN` | SADE 서버에 설정한 CodeScan API 토큰 |
| Variable | `SADE_SCAN_RUNNER` | 사내망에서만 SADE에 접속할 수 있을 때 사용하는 러너 라벨 |
| Variable | `SADE_CA_CERT` | 사설 인증서를 사용할 때 러너에 설치한 CA 파일 경로 |
| Variable 및 Secret | `SADE_MAVEN_USERNAME`, `SADE_MAVEN_TOKEN` | 회사의 워크플로 토큰이 javac 플러그인 패키지를 읽을 수 없을 때 사용 |

SADE에 등록한 GitHub 연결에는 대상 저장소의 `Contents: Read`와 `Actions: Read` 권한을 부여합니다. [SADE API 인증과 GitHub Packages 설정](../../README.md)

근거 업로드만 수행하려면 Action에 `request-scan: 'false'`를, 재사용 워크플로에는 `request-scan: false`를 넘깁니다.

## 결과 확인

인덱스 모드에서는 Actions의 `sade-code-evidence-index`에서 빌드 대상과 재사용한 아티팩트를 확인할 수 있습니다. 일반 워크플로의 `sade-code-evidence`에는 빌드 보고서와, 수집된 경우 컴파일러 기록이 들어 있습니다. 실행 요약의 스캔 ID를 SADE에서 열어 **커밋 SHA, 빌드 해시, 컴파일러 검증 상태**를 확인합니다. [배포 근거 연동 안내](../../README.md#after-deploying)

## 배포 성공 후 같은 Action 호출하기

회사 배포 Job이 성공한 뒤 `sade-action`을 `phase: cd`로 호출합니다. 자동 재스캔을 사용하려면 CI에서 반환된 `artifact-id`를 CD에 전달합니다. 재사용 워크플로를 호출했다면 `needs.<CI-Job>.outputs.artifact-id`로 받을 수 있습니다. 별도 실행에서는 릴리스 메타데이터에 앱 커밋, CI 아티팩트 ID, 빌드 ID를 전달합니다.

```yaml
- uses: BoB-15th-SADE/sade-api/.github/actions/sade-action@6bdbe998f2b1b99cea0bbceca76bd251d3775516
  with:
    phase: cd
    ci-artifact-id: ${{ needs.ci.outputs.artifact-id }}
    container: orders
    ci-release: release
    ci-build-id: ${{ steps.release.outputs.build-id }}
    release-image: ${{ steps.release.outputs.image }}
    environment: staging
    deployment-version: ${{ github.sha }}
    config-revision: ${{ steps.deploy.outputs.config-revision }}
    server: ${{ vars.SADE_URL }}
    source-id: ${{ vars.SADE_SOURCE_ID }}
    ca-cert: ${{ vars.SADE_CA_CERT }}
  env:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
```

Spring Boot 예제는 앱 저장소에서 앱 커밋으로 실행합니다. `release/`에는 CI의 JAR과 두 보고서가 있어야 하며, 러너는 배포된 컨테이너에 접근할 수 있어야 합니다. 배포 JAR과 Actuator 내부 URL을 이미 확보했다면 `jar`, `service`, `mappings-url`로 수집할 수도 있습니다.

Node.js는 `service`, CI의 `build-id`, 배포에서 관측한 `digest` 또는 `artifact-file`을 전달합니다. 등록 API를 수집했다면 `node-routes`에 캡처 파일을 지정합니다. 별도 CD 저장소를 연결한 경우 `app-repo`, `app-sha`, `app-branch`도 지정합니다.

CD는 실행당 배포 근거 아티팩트 하나를 올립니다. 재스캔은 지정한 CI·CD 아티팩트를 읽고 실제 배포 빌드가 일치하는지 확인합니다. 결과의 `ci_build_match: match`와 수집한 `registered_routes`를 확인합니다.
