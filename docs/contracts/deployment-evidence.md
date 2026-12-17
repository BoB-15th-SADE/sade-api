# 서비스·환경별 배포 근거

Inventory는 서비스·메서드·경로마다 자산 하나를 유지한다. API 상세의 `deployment_evidence`에는 환경별 배포 등록, 공식 명세 비교, 호출 수와 마지막 관측 시각, 판정 사유 및 사용한 입력 참조가 들어간다. 아래 값은 운영자가 근거를 확보한 경우에만 지정한다.

`GET /api/v1/settings`에서 현재 버전을 확인한 뒤 `PATCH /api/v1/settings`에 `base_version`과 `deployment_scopes` 배열을 전달한다. 기존 배열을 교체하므로 유지할 서비스·환경도 함께 보낸다. 서비스·환경 조합은 배열 안에서 고유하다. 설정 저장 시 재매핑이 예약된다.

| 입력 | 근거 |
| --- | --- |
| `code_service`, `code_input_ref` | 선택한 스캔 산출물의 서비스명을 운영 서비스로 연결한다. 참조 형태는 `staging.code_inventory:<inventory ID>`이다. 대상이 모호하거나 다른 스캔이면 결합하지 않는다. |
| `deployment_ref`, `registered_routes` | 해당 환경에서 확인한 등록 목록의 출처와 메서드·경로 쌍이다. 목록에서 빠진 경로는 미확인이다. 기존 CodeScan이 확인한 배포 등록 근거도 사용한다. |
| `official_spec_ref`, `official_path_prefix` | 해당 서비스·환경의 공식 목록이 완전한 경로 범위와 업로드 ID `staging.openapi_spec:<spec ID>`를 지정한다. 예를 들어 `/v1`은 `/v10`을 포함하지 않는다. |
| `observation` | `log_input_ref`에 `staging.log_inventory:<log inventory ID>`를 넣고 시간대가 있는 `start`, `end`, `minimum_seconds`, `complete`를 제공한다. `complete`는 운영자가 해당 서비스·환경에서 기간 전체의 수집을 확인했다는 뜻이다. 최초·최종 이벤트만으로 수집의 연속성을 보증할 수 없다. |

배포 설정이 없어도 매퍼는 서비스 로그와 코드·명세를 비교해 대표 상태를 저장한다. 코드나 명세에 있고 서비스 로그에서 호출이 없으면 Zombie, 명세에 없는 코드 경로에 호출이 있거나 비교 가능한 로그 전용 경로가 2xx를 받은 경우 Shadow다. 이때 `state_scope_status`는 `service_logs`이고 Zombie 상세에는 해당 서비스에서 실제 관측한 첫·마지막 로그 시각을 제공한다. 명세에만 있는 경로의 404·405 응답은 `route_not_found`로 유지한다.

배포 등록이 확인되고 같은 환경의 공식 범위에 API가 없으면 환경별 명세 누락으로 기록한다. 해당 환경의 Shadow 대표 상태에는 호출 근거도 필요하다. Zombie는 배포가 확인되고 최소 관측 시간 이상 수집이 완료된 해당 입력에서 귀속 호출이 0일 때 성립한다. 관측 시간이 짧거나 수집 공백이 있는 경우에도 확인된 양의 호출 수는 보존한다. 같은 환경에서 둘 다 확인되면 대표 상태는 Zombie이며 상세에서 두 판정을 각각 확인할 수 있다.

명세나 코드에 폐기 예정(deprecated) 표시가 있고(`sade.deprecated`) 호출이 있으면 대표 상태는 Zombie다. 대체됐지만 아직 제거되지 않았고 호출하는 쪽이 옮기지 않은 API다. 환경별 판정이 충돌해도 이 규칙을 따른다. 404·405 응답만 있는 경로(`route_not_found`)와 API가 아닌 행은 여전히 비워 둔다.

호출 0건으로 Zombie가 되려면 그 서비스 로그의 첫 시각과 마지막 시각 사이가 설정 `zombie_min_observation_days`(0~365일, 기본 0 = 제한 없음) 이상이어야 한다. 모자라면 대표 상태를 비우고 `sade.state_hold: "observation_too_short"`를 남긴다. 위의 폐기 예정 규칙에는 이 기간이 적용되지 않는다.

환경별 판정이 충돌하거나 배포 근거가 있는 환경에 호출을 명확히 귀속할 수 없으면 전체 상태를 비워 둔다. 환경 이름만 있는 로그는 서비스 기준 판정을 막지 않는다. 과거 산출물에 배포 판정이 없을 때도 비워 둔다. 기존 `sade.status`는 명세·코드·로그 출처를 비교하는 별도 필드다.
