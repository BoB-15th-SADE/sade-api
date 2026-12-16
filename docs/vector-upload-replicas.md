# 파일 업로드·Syslog·Kafka를 Vector 두 대로 분산하기

기본 설정에서는 Vector 한 대가 동작합니다. 아래 구성을 적용하면 같은 호스트의 두 컨테이너가 로그를 나눠 처리하고 같은 ClickHouse에 저장합니다. 기존 서비스 이름인 `vector`와 `vector-upload-2`를 그대로 사용합니다.

| 입력 | 두 수집기가 나누는 단위 | 확인할 점 |
| --- | --- | --- |
| CSV·JSONL·접근 로그 | 백엔드가 묶음 단위로 번갈아 전송 | 작은 파일은 한 대에서 끝날 수 있습니다. |
| Syslog | 첫 번째 수집기가 수신한 메시지별로 한 대를 무작위 선택 | 한 연결도 분산됩니다. 두 대의 건수는 정확히 같지 않을 수 있습니다. |
| Kafka | 같은 소비자 그룹에서 파티션을 분담 | 토픽 하나에 파티션이 하나라면 한 대만 읽습니다. 두 대의 처리량은 파티션별 유입량에 따라 달라집니다. |

## 실행

진행 중인 업로드가 끝나면 Syslog 발신을 잠시 멈추거나 발신 측에 대기열을 설정하세요. 저장소 최상위 폴더에서 실행합니다. 기존 설치는 같은 Compose 프로젝트 이름과 환경 파일을 유지하세요.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml config --quiet
docker compose -f compose.yaml -f compose.log-scale.yaml up -d --build
docker compose -f compose.yaml -f compose.log-scale.yaml ps backend vector vector-upload-2
```

세 서비스가 모두 `healthy` 상태가 되면 대시보드에서 기존 연결과 매핑을 확인하고 전송을 재개합니다. 백엔드는 시작할 때와 매핑이 바뀔 때 두 대에 설정을 반영합니다. 두 번째 수집기는 호스트에 포트를 열지 않습니다.

각 수집기의 기본 작업 스레드는 4개입니다. `.env`의 `SADE_VECTOR_THREADS_PER_INSTANCE`로 조절할 수 있습니다.

저장소의 Kafka 데모(`compose.ingest-override.yaml`)는 기본 수집기와 백엔드만 데모 네트워크에 연결합니다. 데모에서 두 대를 시험하려면 로컬 오버라이드에 `vector-upload-2`도 추가하고 `vector`와 같은 `networks` 및 `SADE_CLICKHOUSE_URL`을 설정하세요. 두 수집기에서 모두 접근 가능한 별도 브로커를 사용해도 됩니다.

## 실시간 로그

- **Syslog** 발신 주소와 포트는 그대로 둡니다. 첫 번째 수집기가 TLS 연결과 일반 TCP·UDP의 발신자 허용 검사를 담당합니다. 미리보기는 여기서만 만들고, 매핑 적용 후에는 허용된 메시지를 직접 처리하거나 두 번째 수집기로 전달합니다. 이때 별도 인증서로 서로를 확인하는 TLS 연결을 사용합니다. 두 수집기가 각각 매핑·정규화·마스킹·저장을 수행합니다.
- **Kafka** 연결은 대시보드에 한 번만 등록합니다. 두 수집기가 같은 토픽과 소비자 그룹을 사용합니다. 미리보기는 실제 저장용 그룹과 분리되며, 기간을 지정하면 두 수집기가 해당 기간에 같은 그룹을 사용합니다. 두 수집기 모두 브로커 주소에 연결할 수 있어야 합니다. 호스트 이름을 직접 지정하면 두 대에 동일한 `SADE_EXTRA_HOSTS`가 적용됩니다.
- **장애 시** Syslog는 첫 번째 수집기에서만 받습니다. 두 번째 수집기가 멈추면 전달 대기열이 차면서 수신이 지연될 수 있습니다. 메모리에 대기 중인 메시지는 재시작 시 사라질 수 있고 UDP는 재전송을 보장하지 않습니다. Kafka는 소비자 재할당 중 처리가 지연되거나 마지막 커밋 이후의 메시지를 다시 읽을 수 있습니다.

## 분산 확인

파일은 2,000줄이 넘는 예시로, Syslog는 여러 메시지로, Kafka는 여러 파티션에 보낸 메시지로 확인합니다. 전송 전후에 아래 명령으로 수집기별 매핑 입력 건수를 비교하세요.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml exec -T backend python -c "from sade_backend.services import vector_client as v; [print(url, {k: n['received'] for k, n in v.event_counts(url).items() if k.endswith('_mapping')}) for url in v.stream_urls('http://vector:8686')]"
```

양쪽 매핑 건수가 모두 증가하면 분산이 동작한 것입니다. 대시보드는 각 수집기가 매핑을 불러온 이후의 수신·저장·제외 건수를 합산합니다. 재시작이나 설정 변경으로 각 수집기의 카운터가 별도로 초기화될 수 있습니다. 한쪽의 통계를 얻지 못하면 합계 표시를 보류합니다. 중복 처리 후의 최종 저장 건수는 ClickHouse에서 따로 확인하세요.

## 운영 시 유의점

- 묶음당 최대 2,000행, 원본 데이터 추정치 약 2 MiB를 기준으로 나눕니다. 큰 한 행은 쪼개지 않습니다. 두 대 사용 시 파일 하나에 최대 8개 요청이 동시에 진행됩니다.
- 제공된 Compose 설정은 `SADE_VECTOR_UPLOAD_REPLICAS`와 `SADE_VECTOR_STREAM_REPLICAS`에 같은 두 번째 수집기를 지정합니다. 실시간 분산은 추가 수집기 한 대를 지원합니다. 두 번째 수집기는 자체 데이터 볼륨과 별도의 설정 볼륨(`SADE_VECTOR_UPLOAD_MAPPING_DIR`)을 사용합니다. 설정 볼륨과 Kafka 인증 자료는 수집기에 읽기 전용으로 연결됩니다.
- 파일은 한 대라도 해당 매핑을 불러오지 못하면 전송을 시작하지 않습니다. 도중에 오류가 나면 일부 행은 이미 저장됐을 수 있습니다. 백엔드는 다른 인스턴스로 자동 재전송하지 않습니다.
- 파일 크기 제한은 그대로 적용됩니다. 같은 서버에서 CPU나 디스크가 부족하거나 ClickHouse 저장이 느리면 처리 속도가 개선되지 않을 수 있습니다.

기본 구성으로 돌아가려면 발신을 잠시 멈추고 저장이 끝난 뒤 아래 명령을 실행합니다. 데이터 볼륨은 유지됩니다. 두 번째 수집기는 다음에 분산 구성을 적용할 때 다시 시작됩니다.

```sh
docker compose -f compose.yaml -f compose.log-scale.yaml stop vector vector-upload-2
docker compose -f compose.yaml up -d --build backend vector
```
