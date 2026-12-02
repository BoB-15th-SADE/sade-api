# GitHub Actions에서 SADE 연결하기

## YAML 한 파일로 시작하기

SADE의 **Source Code → Generate CI workflow**에서 저장소와 브랜치를 선택해 내려받은 YAML을 앱 저장소의 `.github/workflows/sade-ci.yml`에 추가합니다. [정적 예제](sade-ci.yml)를 사용하는 경우 `branches: [main]`을 대상 브랜치로 바꿉니다.

공용 워크플로는 푸시한 SHA를 체크아웃합니다. Spring Boot Maven은 POM에서 모듈과 JDK를 확인하고, 필요한 경우 러너에서 `sade-ci` 프로필을 준비합니다. npm은 `package-lock.json`으로 설치한 뒤 프로젝트의 빌드 스크립트와 패키징을 실행합니다. 대상이 모호하면 같은 YAML의 `with`에 `module: cart`나 `build-tool: maven`을 지정합니다. JDK와 Node.js 버전은 각각 `java-version`과 `node-version`으로 바꿀 수 있습니다.

워크플로는 모듈별 보고서를 `sade-code-evidence` 하나로 올리고, 같은 커밋과 아티팩트 ID로 스캔을 한 번 요청합니다. 기본 Maven 전체 모듈 수집은 최대 17개와 압축 해제 기준 20 MiB 이내입니다.

## 기존 빌드에 Action 추가하기

빌드 Job의 `steps:` 아래에서, 산출물이 만들어진 직후에 호출합니다. 산출물 위치와 SADE에서 사용하는 서비스 이름을 바꿉니다.

```yaml
- uses: BoB-15th-SADE/sade-api/.github/actions/sade-action@1eaf946e2437bbaeaf4ccd93851fc2afb053620f
  with:
    jar: target/app.jar
    service: orders
    server: ${{ vars.SADE_URL }}
    source-id: ${{ vars.SADE_SOURCE_ID }}
    ca-cert: ${{ vars.SADE_CA_CERT }}
  env:
    SADE_CODE_SCAN_API_TOKEN: ${{ secrets.SADE_CODE_SCAN_API_TOKEN }}
```

npm 패키지는 `jar` 대신 `artifact-file`을 사용합니다. 이미지 근거에는 게시한 OCI 매니페스트의 `digest`를 넘길 수 있습니다. 정확히 그 JAR을 컴파일하면서 수집한 `sade-ci-input.json`이 있으면 `compiler-input`으로 함께 넘깁니다.

기존 빌드 Job과 SADE Job을 분리하는 경우 빌드에서 산출물을 올리고, 재사용 워크플로의 `build-artifact`에 아티팩트 이름, `jar` 또는 `artifact-file`에 아티팩트 안의 상대 경로, `service`에 서비스 이름을 지정합니다. 호출 Job에 `needs: build`를 넣으면 빌드 성공 뒤에 실행됩니다.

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

Actions의 `sade-code-evidence`에는 빌드 보고서와, 수집된 경우 컴파일러 기록이 들어 있습니다. 실행 요약의 스캔 ID를 SADE에서 열어 **커밋 SHA, 빌드 해시, 컴파일러 검증 상태**를 확인합니다. 배포 근거는 회사의 기존 배포 이후에 수집합니다. [배포 근거 연동 안내](../../README.md#after-deploying)
