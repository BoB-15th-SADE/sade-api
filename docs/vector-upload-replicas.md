# 로그 파일 업로드를 Vector 두 대로 분산하기

기본 설정에서는 Vector 한 대가 동작합니다. 아래 설정을 적용하면 백엔드가 CSV와 줄 단위 로그(JSONL, nginx·Apache 접근 로그 등)를 작은 묶음으로 나눈 뒤 두 대에 번갈아 보냅니다. 두 대 모두 같은 규칙으로 처리해 같은 ClickHouse에 저장합니다. Syslog와 Kafka는 기존 Vector만 담당합니다.

## 실행

업로드가 진행 중이지 않을 때 저장소 최상위 폴더에서 실행합니다. 기존 설치는 같은 Compose 프로젝트 이름과 환경 파일을 유지하세요.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml config --quiet
docker compose -f compose.yaml -f compose.log-scale.yaml up -d --build
docker compose -f compose.yaml -f compose.log-scale.yaml ps backend vector vector-upload-2
```

세 서비스가 모두 `healthy` 상태가 되면 대시보드에서 평소처럼 파일을 업로드합니다. 백엔드가 시작할 때와 매핑을 변경할 때 저장된 규칙을 두 대에 반영합니다. 추가 인스턴스는 호스트에 포트를 열지 않습니다.

두 대를 같은 호스트에서 실행하면 각 인스턴스가 호스트의 전체 CPU 수만큼 작업 스레드를 만드는 것을 방지하기 위해 인스턴스당 4개를 기본값으로 사용합니다. `.env`에서 `SADE_VECTOR_THREADS_PER_INSTANCE`를 바꿀 수 있습니다. 이 값은 첫 번째 수집기가 담당하는 Syslog와 Kafka의 처리량에도 영향을 줄 수 있습니다. 이 입력을 함께 운영한다면 파일 업로드 중 유입 지연도 확인하세요.

## 분산 확인

동일한 매핑으로 유효한 로그가 2,000줄을 넘는 파일을 올리기 전후에 아래 명령으로 두 대의 수신 건수를 비교합니다.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml exec -T backend python -c "from sade_backend.services import vector_client as v; [print(url, {k: n['received'] for k, n in v.event_counts(url).items() if k.startswith(('csv_', 'lines_'))}) for url in v.upload_urls('http://vector:8686')]"
```

두 대 모두 해당 형식의 수신 건수가 증가하면 분산이 동작한 것입니다. 이 값은 매핑을 불러온 후의 누적 수신 건수입니다. 보관 기간과 중복 처리 등을 반영한 최종 건수는 대시보드에서 별도로 확인하세요.

## 운영 시 유의점

- 묶음당 최대 2,000행, 원본 데이터 추정치 약 2 MiB를 기준으로 나눕니다. 큰 한 행은 쪼개지 않습니다. 두 대 사용 시 파일 하나에 최대 8개 요청이 동시에 진행됩니다.
- 백엔드의 `SADE_VECTOR_UPLOAD_REPLICAS`에 추가 인스턴스의 내부 호스트 이름을 쉼표로 구분해 설정합니다. 포트와 경로는 기존 Vector와 같습니다. 추가 인스턴스는 각자 별도 데이터 볼륨을 사용하고, 백엔드의 `SADE_VECTOR_UPLOAD_MAPPING_DIR` 볼륨을 `/etc/vector-mapping`에 읽기 전용으로 연결합니다.
- 한 대라도 해당 매핑을 불러오지 못하면 전송을 시작하지 않습니다. 도중에 오류가 나면 일부 행은 이미 저장됐을 수 있습니다. 백엔드는 다른 인스턴스로 자동 재전송하지 않습니다.
- 파일 크기 제한은 그대로 적용됩니다. 같은 서버에서 CPU나 디스크가 부족하거나 ClickHouse 저장이 느리면 처리 속도가 개선되지 않을 수 있습니다.

기본 구성으로 돌아가려면 업로드 완료 후 아래 명령을 실행합니다. 데이터 볼륨은 유지됩니다.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml stop vector-upload-2
docker compose -f compose.yaml up -d backend vector
```
