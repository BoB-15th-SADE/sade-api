# 서비스·환경별 배포 근거

Inventory는 서비스·메서드·경로마다 자산 하나를 유지한다. API 상세의 `deployment_evidence`에는 환경별 배포 등록, 공식 명세 비교, 호출 수와 마지막 관측 시각, 판정 사유 및 사용한 입력 참조가 들어간다. 아래 값은 운영자가 근거를 확보한 경우에만 지정한다.

`GET /api/v1/settings`에서 현재 버전을 확인한 뒤 `PATCH /api/v1/settings`에 `base_version`과 `deployment_scopes` 배열을 전달한다. 기존 배열을 교체하므로 유지할 서비스·환경도 함께 보낸다. 서비스·환경 조합은 배열 안에서 고유하다. 설정 저장 시 재매핑이 예약된다.

| 입력 | 근거 |
| --- | --- |
| `code_service`, `code_input_ref` | 선택한 스캔 산출물의 서비스명을 운영 서비스로 연결한다. 참조 형태는 `staging.code_inventory:<inventory ID>`이다. 대상이 모호하거나 다른 스캔이면 결합하지 않는다. |
| `deployment_ref`, `registered_routes` | 해당 환경에서 확인한 등록 목록의 출처와 메서드·경로 쌍이다. 목록에서 빠진 경로는 미확인이다. 기존 CodeScan이 확인한 배포 등록 근거도 사용한다. |
| `official_spec_ref`, `official_path_prefix` | 해당 서비스·환경의 공식 목록이 완전한 경로 범위와 업로드 ID `staging.openapi_spec:<spec ID>`를 지정한다. 예를 들어 `/v1`은 `/v10`을 포함하지 않는다. |
| `observation` | `log_input_ref`에 `staging.log_inventory:<log inventory ID>`를 넣고 시간대가 있는 `start`, `end`, `minimum_seconds`, `complete`를 제공한다. `complete`는 운영자가 해당 서비스·환경에서 기간 전체의 수집을 확인했다는 뜻이다. 최초·최종 이벤트만으로 수집의 연속성을 보증할 수 없다. |

Shadow는 배포 등록이 확인되고 같은 환경의 공식 범위에 API가 없을 때 성립한다. Zombie는 배포가 확인되고 최소 관측 시간 이상 수집이 완료된 해당 입력에서 귀속 호출이 0일 때 성립한다. 관측 시간이 짧거나 수집 공백이 있는 경우에도 확인된 양의 호출 수는 보존한다. 같은 환경에서 둘 다 확인되면 대표 상태는 Zombie이며 상세에서 두 판정을 각각 확인할 수 있다.

환경별 대표 상태가 다르거나 호출의 서비스·환경이 모호하면 전체 상태를 비워 둔다. 과거 산출물에 배포 판정이 없을 때도 비워 둔다. 기존 `sade.status`는 명세·코드·로그 출처를 비교하는 별도 필드다.
