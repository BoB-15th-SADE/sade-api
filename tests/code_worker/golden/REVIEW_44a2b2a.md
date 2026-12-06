# 골든 digest 재기록(44a2b2a) 검토 자료

`tests/code_worker/golden/spring_suite_digests.json`을 다시 기록한 커밋 44a2b2a의 변경을 테스트별로 정리했다.
digest는 해시라서 그대로는 검토할 수 없다. 그래서 이전 기록 시점(d51cce8)과 44a2b2a에서 같은 테스트를 실행해 스캔 결과 전체를 저장하고, 결과끼리 비교했다.
변경을 만든 커밋은 테스트 하나씩 git bisect로 찾았다. 리팩터링 브랜치 커밋이 아니라 main에 이미 들어간 기능 커밋들이다.

## 1. 요약

| 구분 | 테스트 수 | 설명 |
|---|---|---|
| 바뀜 | 392 | d51cce8 이후 출력이 바뀜. 아래 분류 |
| 새로 기록 | 1186 | d51cce8 이후 생긴 테스트. 이전 digest가 없어 비교 대상이 아님 |
| 빠짐 | 7 | 이름이 바뀌었거나 삭제된 테스트 |
| 그대로 | 6 | |

이전 기록 파일은 d51cce8에서 기록한 것이다. d51cce8에서 검사해 보면 바뀐 392건 중 6건만 그때도 이미 실패했다(2-1 참고).

## 2. 바뀐 테스트의 변경 분류

한 테스트가 여러 분류에 들 수 있다. '필드 추가'는 기존 값을 그대로 두고 새 필드만 생긴 경우다. '값 변경'은 기존 값이 달라진 경우로, 검토가 필요한 쪽이다.

| 분류 | 변경 | 원인 커밋 | 종류 | 테스트 수 |
|---|---|---|---|---|
| R | code_flow.json에 routing(게이트웨이·노출 정보) 추가 | 4dcbfdf | 필드 추가 | 392 |
| P | active_profiles 항목에 service·framework·explicit 추가, 프로필 순서·출처 | 4dcbfdf | 필드 추가/값 | 371 |
| D | DB 엣지에 technology·execution·statements 추가 | d9ef45a, 2015e42 | 필드 추가 | 55 |
| A | API code.auth_evidence 추가 | df763c5 | 필드 추가 | 41 |
| N | 서비스 이름 규칙 통일(모듈 폴더명 대신 설정·Compose 이름, SERVICE_NAME_FALLBACK 경고 해소, 별칭 정리) | 7a0ce6e | 값 변경 | 10 |
| H | API 이력 first_change를 더 채우지 않음(null)과 문구 | 1b27bd8 | 값 변경 | 3 |
| T | 개인정보 추적: Spring 공통 패턴 추적(partial→complete, 새 흐름) | adcf499 | 값 변경 | 6 |
| G | 응답 감싸기 제네릭 타입 인자 해석(OrderDto 스키마) | d512fc2 | 값 변경 | 2 |
| C | 컴파일러 증거 확장(evidence id·sha256·artifact_id, ci_enrichment modules·types) | d462039, e2ce3dd | 값 변경 | 5 |
| I | scan.issues 문구·순서·코드(JDBC→database 문구 등) | f5501c0 외 | 값 변경 | 11 |

원인 커밋 제목:
- 4dcbfdf 2026-12-01 feat: 저장소 스캔에 Gateway 설정과 Spring 프로필 선택 추가
- d9ef45a 2026-11-29 feat: DB 접근 결과에 기술과 실행 메서드 정보 추가
- 2015e42 2026-11-30 feat: SQL 명령과 테이블별 읽기·쓰기 정보 기록 및 표시
- df763c5 2026-12-02 fix: Spring 메서드 보안 어노테이션의 클래스·메서드 우선순위 반영
- 7a0ce6e 2026-11-29 feat(codescan): Spring과 Node 서비스 이름 규칙 통일과 별칭 연결
- 1b27bd8 2026-12-02 perf(code): API 변경 기록을 최신 커밋부터 찾아 GitHub 호출을 줄임
- adcf499 2026-12-01 Follow common Spring patterns in Java privacy taint
- d512fc2 2026-12-01 fix(code): 응답 감싸기 클래스의 타입 인자를 사용하는 쪽 import로 찾음
- d462039 2026-12-02 feat: Kotlin 컴파일러 타입·호출 심볼 증거 확장
- e2ce3dd 2026-12-01 feat: 한 번의 코드 스캔에서 모듈별 컴파일러 기록 검증 및 반영
- f5501c0 2026-11-29 feat: MyBatis 매퍼와 SqlSession DB 접근 탐지 추가

### 2-1. d51cce8에서도 이미 실패하던 테스트 (원래 파일이 그때부터 낡았던 것)

- `tests/code_worker/test_flow_target_matching.py::test_ambiguous_target_handler_keeps_service_without_target_api`
- `tests/code_worker/test_routing_declaration.py::TestScanRequestDeclaration::test_a_declared_file_connects_the_outside_path_to_the_service`
- `tests/code_worker/test_routing_declaration.py::TestScanRequestDeclaration::test_the_request_declaration_replaces_the_repository_file`
- `tests/code_worker/test_routing_exposure.py::EndToEnd::test_nginx_edge_to_spring_service`
- `tests/code_worker/test_scan_pipeline.py::test_inherited_interface_and_superclass_mappings_from_fixture`
- `tests/code_worker/test_spring_golden_fixtures.py::test_spring_fixture_output_is_unchanged[spring_shop]`

### 2-2. 기존 값이 바뀐 테스트 (검토 필요)

필드 추가만 있는 테스트는 뺐다. 값 하나마다 '경로: 이전 → 이후' 형태로 적었다. 길이가 긴 값은 줄였다.

#### `tests/code_worker/test_compiler_plugin_calls.py::test_compiler_resolved_call_is_marked_in_call_graph`
- `scan.code_evidence.json.payload.artifact_id`: `"4e375a364b62f632e30304fab384a7fcaa73e0a9678947a58de6437b7be765de"` → `"6a940711063ce1e16b66ee133444605ad5d6cd7d809cc9a3b5d66fde9fd9167c"`
- `scan.code_evidence.json.payload.ci_enrichment.compiler.symbols[0].evidence_ids[0]`: `"ci:fa3d6c4621d5df2165f1b93e504df96641bee32d6548e717fb3f652a77e9324f"` → `"ci:e6d299642eeded453bce61b2896303fa939c6ee181c93ff4cd0fbd54fefd9c56"`
- `scan.code_evidence.json.payload.evidence[0].id`: `"ci:fa3d6c4621d5df2165f1b93e504df96641bee32d6548e717fb3f652a77e9324f"` → `"ci:e6d299642eeded453bce61b2896303fa939c6ee181c93ff4cd0fbd54fefd9c56"`
- `scan.code_evidence.json.payload.evidence[0].sha256`: `"05c2f853ee6fd6e6a494b465e37ba4b4cc1bc1fb60787ba4509b9ad370505e4b"` → `"266fcf47b45f018967086d1d4990b0e8b23f4cba7529a275e577c5645a185cbc"`

#### `tests/code_worker/test_compiler_plugin_calls.py::test_incremental_build_produces_incremental_issue_code`
- `scan.code_evidence.json.payload.artifact_id`: `"bf6a34f620ab030b8c038f3a99f6de9b082a3cd20a8bfeae190146b84e532698"` → `"8a6862d6697155ffc66ecdbefdb11d29c48885761f6ed486684965bc556c4be3"`
- `scan.code_evidence.json.payload.ci_enrichment.compiler.symbols[0].evidence_ids[0]`: `"ci:5d944b76caa3145737bbc0ef8c56dfe3c05388fcfda2cbcf1c5e1f60d4fdc422"` → `"ci:801cfef6adbef523751b3449a2f4d82f95d59753e8dd5699a1a8e3ffdb85b0bb"`
- `scan.code_evidence.json.payload.evidence[0].id`: `"ci:5d944b76caa3145737bbc0ef8c56dfe3c05388fcfda2cbcf1c5e1f60d4fdc422"` → `"ci:801cfef6adbef523751b3449a2f4d82f95d59753e8dd5699a1a8e3ffdb85b0bb"`
- `scan.code_evidence.json.payload.evidence[0].sha256`: `"007068e4e12cc7f687bc0247ad86572b5154bf7de3820217485f4425cb0b93d9"` → `"bc502efb83094b4499085bae8b2b35f6d4c3f307e154c8aed05a279c8b86bc2f"`

#### `tests/code_worker/test_compiler_plugin_calls.py::test_plugin_records_continue_the_trace_into_the_called_method`
- `scan.code_evidence.json.payload.artifact_id`: `"4e375a364b62f632e30304fab384a7fcaa73e0a9678947a58de6437b7be765de"` → `"6a940711063ce1e16b66ee133444605ad5d6cd7d809cc9a3b5d66fde9fd9167c"`
- `scan.code_evidence.json.payload.ci_enrichment.compiler.symbols[0].evidence_ids[0]`: `"ci:fa3d6c4621d5df2165f1b93e504df96641bee32d6548e717fb3f652a77e9324f"` → `"ci:e6d299642eeded453bce61b2896303fa939c6ee181c93ff4cd0fbd54fefd9c56"`
- `scan.code_evidence.json.payload.evidence[0].id`: `"ci:fa3d6c4621d5df2165f1b93e504df96641bee32d6548e717fb3f652a77e9324f"` → `"ci:e6d299642eeded453bce61b2896303fa939c6ee181c93ff4cd0fbd54fefd9c56"`
- `scan.code_evidence.json.payload.evidence[0].sha256`: `"05c2f853ee6fd6e6a494b465e37ba4b4cc1bc1fb60787ba4509b9ad370505e4b"` → `"266fcf47b45f018967086d1d4990b0e8b23f4cba7529a275e577c5645a185cbc"`

#### `tests/code_worker/test_compiler_plugin_calls.py::test_privacy_taint_follows_the_compiler_resolved_call`
- `scan.code_evidence.json.payload.artifact_id`: `"04c24c144d09eab1e88e813dc2c0f947c8e928d0cf3cdd9ac44dcba514bb959e"` → `"48bb33f6dc7715509c07ee2321882f8a637695edcd985029a4a7f8345075d5b0"`
- `scan.code_evidence.json.payload.ci_enrichment.compiler.symbols[0].evidence_ids[0]`: `"ci:a9854ecf9aa7d6ca3f718fad7a6a5dbeb2930b03b663e49c4d66fc74d8d30550"` → `"ci:b6a30936600353c2d53847c17de8d3779528fb3fb025e30d64931c11a919255a"`
- `scan.code_evidence.json.payload.evidence[0].id`: `"ci:a9854ecf9aa7d6ca3f718fad7a6a5dbeb2930b03b663e49c4d66fc74d8d30550"` → `"ci:b6a30936600353c2d53847c17de8d3779528fb3fb025e30d64931c11a919255a"`
- `scan.code_evidence.json.payload.evidence[0].sha256`: `"7b7d77ade7ee6162db8713347a85fe954fc717a6708073db970702eb17810cb9"` → `"7255fe9a0eb491faa6eb59d16ec210880590c6f54e9d45520032fb93e5242ba7"`

#### `tests/code_worker/test_compiler_plugin_calls.py::test_records_for_another_commit_are_not_used`
- `scan.code_evidence.json.payload.artifact_id`: `"794cae61cd47ea25ce23c9a45dc6afa07d7a37f9f743df88360f7eb1d72f6b22"` → `"d4271f38ad3d85733552954507da6ac1d7cbacf46b9b7564fcbc44b07ec1c80d"`
- `scan.code_evidence.json.payload.ci_enrichment`: `{"schema_version": "spring-ci-library-v1", "compiler": {"status": "ignored", "reasons": ["build_unverified"], "symbols": []}, "dependencies": [], "dependency_re` → `"(없음)"`
- `scan.code_evidence.json.payload.engine_version`: `"spring-mvc-code-evidence-v1+spring-ci-library-v1"` → `"spring-mvc-code-evidence-v1"`
- `scan.code_evidence.json.payload.reasons[0]`: `"build_commit_mismatch"` → `"ci_input_invalid"`

#### `tests/code_worker/test_flow_target_matching.py::test_external_host_and_generic_property_keep_external_endpoint`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in caller"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at caller/src/ma`

#### `tests/code_worker/test_flow_target_matching.py::test_gateway_service_name_from_compose_environment_is_used_for_route`
- `scan.code_flow.json.edges[0].to`: `"service_gateway_edge_gateway"` → `"service_gateway_gateway"`
- `scan.code_flow.json.edges[1].from`: `"service_gateway_edge_gateway"` → `"service_gateway_gateway"`
- `scan.code_flow.json.edges[1].route.edge`: `"(없음)"` → `true`
- `scan.code_flow.json.nodes.service_gateway_edge_gateway`: `{"kind": "service", "name": "edge-gateway", "evidence": [{"file": "gateway/src/main/resources/application.yml", "line": 6}]}` → `"(없음)"`
- `scan.code_flow.json.nodes.service_gateway_gateway`: `"(없음)"` → `{"kind": "service", "name": "gateway", "evidence": [{"file": "gateway/src/main/resources/application.yml", "line": 6}]}`

#### `tests/code_worker/test_flow_target_matching.py::test_property_name_without_matching_target_api_keeps_external_host`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in caller"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at caller/src/ma`

#### `tests/code_worker/test_jdbc_access.py::test_unreached_jdbc_candidates_with_same_host_keep_distinct_ports`
- `scan.code_flow.json.scan.issues[1].detail`: `"No Controller path confirmed for JDBC call at app/src/main/java/x/Items.java:8"` → `"No Controller path confirmed for database call at app/src/main/java/x/Items.java:8"`
- `scan.code_flow.json.scan.issues[2].detail`: `"No Controller path confirmed for JDBC call at app/src/main/java/x/Items.java:8"` → `"No Controller path confirmed for database call at app/src/main/java/x/Items.java:8"`

#### `tests/code_worker/test_jdbc_access.py::test_unreached_jdbc_execution_keeps_service_database_edge_without_entry_api`
- `scan.code_flow.json.scan.issues[0].detail`: `"No Controller path confirmed for JDBC call at app/src/main/java/x/Items.java:8"` → `"No Controller path confirmed for database call at app/src/main/java/x/Items.java:8"`

#### `tests/code_worker/test_priority_source_evidence.py::test_jdbc_unknown_sql_and_unbound_write_do_not_invent_api_write_evidence`
- `scan.code_flow.json.scan.issues[0].detail`: `"No Controller path confirmed for JDBC call at app/src/main/java/x/Api.java:7"` → `"No Controller path confirmed for database call at app/src/main/java/x/Api.java:7"`

#### `tests/code_worker/test_profile_paths.py::test_profile_group_members_follow_the_group`
- `scan.code_inventory.json.active_profiles...profiles[0]`: `"dev"` → `"prod"`
- `scan.code_inventory.json.active_profiles...profiles[1]`: `"prod"` → `"dev"`
- `scan.code_inventory.json.active_profiles...sources`: `[{"file": "src/main/resources/application.yml", "line": 5}]` → `[{"file": "src/main/resources/application.yml", "line": 5}, {"file": "src/main/resources/application.yml", "line": 7}]`

#### `tests/code_worker/test_profile_paths.py::test_the_profile_listed_last_wins`
- `scan.code_inventory.json.active_profiles...profiles[0]`: `"dev"` → `"local"`
- `scan.code_inventory.json.active_profiles...profiles[1]`: `"local"` → `"dev"`

#### `tests/code_worker/test_scan_dto_properties.py::test_same_nested_dto_has_separate_request_and_response_fields`
- `scan.code_flow.json.privacy_flows.flows`: `[]` → `[{"entry_api": {"service": "service", "method": "POST", "path": "/account"}, "source": {"field": "accounts.password", "file": "src/main/java/shop/OrderControlle`
- `scan.code_inventory.json.apis[0].code.privacy_taint.findings`: `[]` → `[{"source": {"field": "accounts.password", "file": "src/main/java/shop/OrderController.java", "line": 3, "types": ["password"]}, "sink": {"kind": "response", "f`

#### `tests/code_worker/test_scan_field_enrichment.py::test_active_profile_overrides_default_dynamic_primary`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in app"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/res` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at app/src/main/`

#### `tests/code_worker/test_scan_field_enrichment.py::test_dynamic_datasource_with_explicit_profile_resolves_unique_database`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in app"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/res` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at app/src/main/`

#### `tests/code_worker/test_scan_mapping_regressions.py::test_compose_environment_overrides_configuration_property_without_guessing`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in app"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/res` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at app/src/main/`
- `scan.code_inventory.json.scan.issues`: `[{"code": "SERVICE_NAME_FALLBACK", "at": "/apis", "detail": "Using module name for service in app"}, {"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/res` → `[{"code": "MEDIA_TYPE_UNRESOLVED", "at": "/apis/0/fields/responses/0/body/content/0/media_type", "detail": "Response media type is not declared at app/src/main/`

#### `tests/code_worker/test_scan_pipeline.py::test_a_history_rate_limit_does_not_fail_the_scan`
- `scan.code_inventory.json.scan.issues[2].detail`: `"Commit history could not be read (HTTPStatusError); first_change and last_change stay empty for the remaining APIs."` → `"Commit history could not be read (HTTPStatusError); last_change stays empty for the remaining APIs."`

#### `tests/code_worker/test_scan_pipeline.py::test_api_history_shares_git_fetches_for_handlers_in_one_file`
- `scan.code_inventory.json.apis[0].code.first_change`: `{"author_login": "alice", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "at": "2024-01-01T00:00:00Z"}` → `null`
- `scan.code_inventory.json.apis[1].code.first_change`: `{"author_login": "alice", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "at": "2024-01-01T00:00:00Z"}` → `null`

#### `tests/code_worker/test_scan_pipeline.py::test_api_history_survives_handler_parameter_type_change`
- `scan.code_inventory.json.apis[0].code.first_change`: `{"author_login": "creator", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "at": "2024-01-01T00:00:00Z"}` → `null`

#### `tests/code_worker/test_scan_pipeline.py::test_api_provenance_uses_codeowners_and_only_handler_changes`
- `scan.code_inventory.json.apis[0].code.first_change`: `{"author_login": "creator", "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "at": "2024-01-01T00:00:00Z"}` → `null`

#### `tests/code_worker/test_scan_pipeline.py::test_feign_annotation_url_resolves_default_and_compose_override`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 28건

#### `tests/code_worker/test_scan_pipeline.py::test_feign_annotation_url_takes_precedence_over_configured_url`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 10건

#### `tests/code_worker/test_scan_pipeline.py::test_feign_configured_url_takes_precedence_over_name`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 10건

#### `tests/code_worker/test_scan_pipeline.py::test_feign_configured_url_uses_active_profile_override`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 10건

#### `tests/code_worker/test_scan_pipeline.py::test_feign_unresolved_declared_url_does_not_fall_back_to_name[@FeignClient(name="target-service")-caller_config1]`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 9건

#### `tests/code_worker/test_scan_pipeline.py::test_feign_unresolved_declared_url_does_not_fall_back_to_name[@FeignClient(name="target-service", url="${MISSING_URL}")-]`
- `scan.OpenAPI/router-service.json`: `{"openapi": "3.1.0", "info": {"title": "router-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/router.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "router", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.OpenAPI/target-service.json`: `{"openapi": "3.1.0", "info": {"title": "target-service", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-s` → `"(없음)"`
- `scan.OpenAPI/target.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "target", "version": "feign-url"}, "paths": {"/item": {"get": {"responses": {"200": {"description": ""}}}}}, "x-sade": {"`
- `scan.code_flow.json.call_graph.functions[1].entry_apis[0].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"router-service"` → `"router"`
- `scan.code_flow.json.call_graph.functions[2].entry_apis[0].service`: `"target-service"` → `"target"`
- `scan.code_flow.json.call_graph.functions[2].service`: `"target-service"` → `"target"`
- … 외 9건

#### `tests/code_worker/test_scan_pipeline.py::test_inherited_interface_and_superclass_mappings_from_fixture`
- `scan.OpenAPI/order-api.json.components.schemas.ApiResponse_OrderDto.properties.data.$ref`: `"(없음)"` → `"#/components/schemas/OrderDto"`
- `scan.OpenAPI/order-api.json.components.schemas.ApiResponse_OrderDto.properties.data.x-sade-unknown`: `"unresolved"` → `"(없음)"`
- `scan.OpenAPI/order-api.json.components.schemas.OrderDto`: `"(없음)"` → `{"type": "object", "properties": {"id": {"type": "string", "format": "uuid"}, "orderNo": {"type": "string"}, "status": {"type": "string"}, "createdAt": {"type":`
- `scan.code_flow.json.privacy_flows.flows`: `[]` → `[{"entry_api": {"service": "order-api", "method": "POST", "path": "/api/v1/orders"}, "source": {"field": "contactEmail", "file": "order-service/src/main/java/co`
- `scan.code_inventory.json.$defs.ApiResponse_OrderDto.properties.data.$ref`: `"(없음)"` → `"#/$defs/OrderDto"`
- `scan.code_inventory.json.$defs.ApiResponse_OrderDto.properties.data.state`: `"unresolved"` → `"(없음)"`
- `scan.code_inventory.json.$defs.OrderDto`: `"(없음)"` → `{"type": "object", "properties": {"id": {"type": "string", "format": "uuid"}, "orderNo": {"type": "string"}, "status": {"type": "string"}, "createdAt": {"type":`
- `scan.code_inventory.json.apis[2].code.privacy_taint.findings`: `[]` → `[{"source": {"field": "contactEmail", "file": "order-service/src/main/java/com/shop/order/web/OrderController.java", "line": 32, "types": ["email"]}, "sink": {"`
- … 외 2건

#### `tests/code_worker/test_scan_pipeline.py::test_spring_compose_scan_builds_three_contract_artifacts`
- `scan.OpenAPI/orders-service.json`: `{"openapi": "3.1.0", "info": {"title": "orders-service", "version": "scan-1"}, "paths": {"/orders/{id}": {"get": {"responses": {"200": {"description": ""}}, "pa` → `"(없음)"`
- `scan.OpenAPI/orders.json`: `"(없음)"` → `{"openapi": "3.1.0", "info": {"title": "orders", "version": "scan-1"}, "paths": {"/orders/{id}": {"get": {"responses": {"200": {"description": ""}}, "parameters`
- `scan.code_flow.json.call_graph.functions[0].entry_apis[0].service`: `"orders-service"` → `"orders"`
- `scan.code_flow.json.call_graph.functions[0].service`: `"orders-service"` → `"orders"`
- `scan.code_flow.json.call_graph.functions[1].service`: `"orders-service"` → `"orders"`
- `scan.code_flow.json.edges[0].from`: `"service_orders_orders_service"` → `"service_orders_orders"`
- `scan.code_flow.json.nodes.service_orders_orders`: `"(없음)"` → `{"kind": "service", "name": "orders", "evidence": [{"file": "orders/src/main/java/shop/OrderController.java", "line": 4}], "aliases": [{"name": "orders-service"`
- `scan.code_flow.json.nodes.service_orders_orders_service`: `{"kind": "service", "name": "orders-service", "evidence": [{"file": "orders/src/main/java/shop/OrderController.java", "line": 4}]}` → `"(없음)"`
- … 외 3건

#### `tests/code_worker/test_spring_golden_fixtures.py::test_spring_fixture_output_is_unchanged[spring_shop]`
- `scan.OpenAPI/order-api.json.components.schemas.ApiResponse_OrderDto.properties.data.$ref`: `"(없음)"` → `"#/components/schemas/OrderDto"`
- `scan.OpenAPI/order-api.json.components.schemas.ApiResponse_OrderDto.properties.data.x-sade-unknown`: `"unresolved"` → `"(없음)"`
- `scan.OpenAPI/order-api.json.components.schemas.OrderDto`: `"(없음)"` → `{"type": "object", "properties": {"id": {"type": "string", "format": "uuid"}, "orderNo": {"type": "string"}, "status": {"type": "string"}, "createdAt": {"type":`
- `scan.code_flow.json.privacy_flows.flows`: `[]` → `[{"entry_api": {"service": "order-api", "method": "POST", "path": "/api/v1/orders"}, "source": {"field": "contactEmail", "file": "order-service/src/main/java/co`
- `scan.code_inventory.json.$defs.ApiResponse_OrderDto.properties.data.$ref`: `"(없음)"` → `"#/$defs/OrderDto"`
- `scan.code_inventory.json.$defs.ApiResponse_OrderDto.properties.data.state`: `"unresolved"` → `"(없음)"`
- `scan.code_inventory.json.$defs.OrderDto`: `"(없음)"` → `{"type": "object", "properties": {"id": {"type": "string", "format": "uuid"}, "orderNo": {"type": "string"}, "status": {"type": "string"}, "createdAt": {"type":`
- `scan.code_inventory.json.apis[2].code.privacy_taint.findings`: `[]` → `[{"source": {"field": "contactEmail", "file": "order-service/src/main/java/com/shop/order/web/OrderController.java", "line": 32, "types": ["email"]}, "sink": {"`
- … 외 2건

#### `tests/code_worker/test_taint_accuracy.py::test_aggregate_taint_precision`
- `scan.code_inventory.json.apis[0].code.privacy_taint.status`: `"partial"` → `"complete"`
- `scan.code_inventory.json.apis[0].code.privacy_taint.unresolved`: `["call_target_unresolved"]` → `[]`

#### `tests/code_worker/test_taint_accuracy.py::test_an_argument_a_resolver_fills_is_not_request_data`
- `scan.code_inventory.json.apis[0].code.privacy_taint.status`: `"partial"` → `"complete"`
- `scan.code_inventory.json.apis[0].code.privacy_taint.unresolved`: `["call_target_unresolved"]` → `[]`

#### `tests/code_worker/test_taint_accuracy.py::test_real_repository_patterns`
- `scan.code_inventory.json.apis[0].code.privacy_taint.status`: `"partial"` → `"complete"`
- `scan.code_inventory.json.apis[0].code.privacy_taint.unresolved`: `["call_target_unresolved"]` → `[]`

## 3. 바뀐 테스트 전체 목록

| 테스트 | 분류 |
|---|---|
| `test_application_contexts.py::test_compile_only_module_is_not_registered_in_application` | P, R |
| `test_application_contexts.py::test_component_scan_shorthand_registers_shared_controller[@ComponentScan("x.shared")]` | P, R |
| `test_application_contexts.py::test_component_scan_shorthand_registers_shared_controller[@ComponentScan(basePackages = {"x.*"})]` | P, R |
| `test_application_contexts.py::test_component_scan_shorthand_registers_shared_controller[@ComponentScan({"x.shared", "x.other"})]` | P, R |
| `test_application_contexts.py::test_component_scan_shorthand_registers_shared_controller[@ComponentScan({"x.shared",\n\t"x.other",\n\t"x.more"})]` | P, R |
| `test_application_contexts.py::test_component_scan_shorthand_registers_shared_controller[@ComponentScan({"x.shared",\r\n\t"x.other"})]` | P, R |
| `test_application_contexts.py::test_conditional_controller_remains_declared_in_both_applications` | P, R |
| `test_application_contexts.py::test_conflicting_profile_value_keeps_mapping_unresolved` | P, R |
| `test_application_contexts.py::test_controller_outside_every_application_is_reported` | P, R |
| `test_application_contexts.py::test_dependency_without_component_scan_does_not_register_controller` | P, R |
| `test_application_contexts.py::test_maven_dependency_registers_controller_from_another_module` | P, R |
| `test_application_contexts.py::test_maven_test_scope_dependency_does_not_register_controller` | P, R |
| `test_application_contexts.py::test_method_profile_is_reported_without_dropping_declared_api` | P, R |
| `test_application_contexts.py::test_missing_application_value_uses_mapping_placeholder_default` | P, R |
| `test_application_contexts.py::test_missing_module_graph_does_not_guess_shared_controller_ownership` | P, R |
| `test_application_contexts.py::test_pre_gradle_7_compile_dependency_registers_shared_controller` | P, R |
| `test_application_contexts.py::test_profile_controller_remains_in_declared_api_list` | P, R |
| `test_application_contexts.py::test_shared_controller_database_flow_uses_each_application` | D, P, R |
| `test_application_contexts.py::test_shared_controller_uses_each_applicable_advice` | P, R |
| `test_application_contexts.py::test_shared_controller_uses_each_application_path_service_and_flow` | P, R |
| `test_application_contexts.py::test_shared_controller_without_http_or_database_call_has_no_flow_edge` | P, R |
| `test_application_contexts.py::test_unreachable_shared_http_call_does_not_create_fake_service` | P, R |
| `test_code_evidence.py::test_a_build_pinned_to_another_commit_is_skipped_not_fatal` | P, R |
| `test_code_evidence.py::test_definitions_have_stable_ids_and_slash_normalized_paths` | P, R |
| `test_code_evidence.py::test_unreadable_ci_input_is_a_reason` | P, R |
| `test_compiler_plugin_calls.py::test_compiler_resolved_call_is_marked_in_call_graph` | C, P, R |
| `test_compiler_plugin_calls.py::test_incremental_build_produces_incremental_issue_code` | C, P, R |
| `test_compiler_plugin_calls.py::test_plugin_records_continue_the_trace_into_the_called_method` | C, P, R |
| `test_compiler_plugin_calls.py::test_privacy_taint_follows_the_compiler_resolved_call` | C, P, R |
| `test_compiler_plugin_calls.py::test_records_for_another_commit_are_not_used` | C, P, R |
| `test_compiler_plugin_calls.py::test_source_alone_stops_at_the_untyped_call` | P, R |
| `test_compiler_plugin_calls.py::test_source_only_call_graph_has_no_compiler_resolved` | P, R |
| `test_database_candidates.py::test_candidates_with_same_host_and_name_keep_distinct_ports` | D, P, R |
| `test_database_candidates.py::test_known_profile_excludes_inactive_database` | D, P, R |
| `test_database_candidates.py::test_multiple_dynamic_datasources_without_primary_emit_candidates` | D, P, R |
| `test_database_candidates.py::test_unknown_profile_emits_each_known_database_as_candidate` | D, P, R |
| `test_database_metadata.py::test_custom_naming_strategy_leaves_implicit_table_unresolved` | D, P, R |
| `test_database_metadata.py::test_custom_repository_name_is_not_treated_as_spring_data_query` | D, P, R |
| `test_database_metadata.py::test_empty_table_annotation_does_not_raise_or_invent_a_name` | D, P, R |
| `test_database_metadata.py::test_explicit_query_with_unknown_verb_does_not_use_derived_method_name` | D, P, R |
| `test_database_metadata.py::test_explicit_table_name_after_nested_constraint_is_used` | D, P, R |
| `test_database_metadata.py::test_jpa_compliant_implicit_and_camel_case_physical_naming_resolve_table` | D, P, R |
| `test_database_metadata.py::test_nested_constraint_name_is_not_mistaken_for_table_name` | D, P, R |
| `test_database_metadata.py::test_standard_physical_naming_strategy_resolves_implicit_table` | D, P, R |
| `test_database_metadata.py::test_static_query_with_leading_comment_sets_operation` | D, P, R |
| `test_database_metadata.py::test_table_annotation_without_parentheses_does_not_raise` | D, P, R |
| `test_database_metadata.py::test_table_schema_is_preserved_with_annotation_evidence` | D, P, R |
| `test_flow_target_matching.py::test_ambiguous_target_handler_keeps_service_without_target_api` | P, R |
| `test_flow_target_matching.py::test_compile_only_implementation_is_not_assumed_deployed` | P, R |
| `test_flow_target_matching.py::test_compose_host_and_container_port_link_to_unique_target_api` | P, R |
| `test_flow_target_matching.py::test_conditional_mapping_is_not_selected_without_request_condition_evidence` | P, R |
| `test_flow_target_matching.py::test_external_host_and_generic_property_keep_external_endpoint` | I, P, R |
| `test_flow_target_matching.py::test_gateway_profile_routes_keep_their_own_targets_and_rewrite_rules` | R |
| `test_flow_target_matching.py::test_gateway_rewrite_links_only_gateway_route_to_target_api` | P, R |
| `test_flow_target_matching.py::test_gateway_service_name_from_compose_environment_is_used_for_route` | N, P, R |
| `test_flow_target_matching.py::test_generic_property_service_name_is_candidate_without_address` | P, R |
| `test_flow_target_matching.py::test_gradle_runtime_module_implementation_connects_controller_to_repository` | D, P, R |
| `test_flow_target_matching.py::test_h2_memory_datasource_has_database_node_without_host` | D, P, R |
| `test_flow_target_matching.py::test_invalid_declared_http_address_keeps_call_unresolved[http://[bad/items]` | P, R |
| `test_flow_target_matching.py::test_invalid_declared_http_address_keeps_call_unresolved[http://target:invalid/items]` | P, R |
| `test_flow_target_matching.py::test_literal_mapping_is_preferred_over_variable_mapping` | P, R |
| `test_flow_target_matching.py::test_mongodb_uri_and_repository_call_create_database_access` | D, P, R |
| `test_flow_target_matching.py::test_profile_only_datasource_is_not_selected_without_profile` | D, P, R |
| `test_flow_target_matching.py::test_property_name_without_matching_target_api_keeps_external_host` | I, P, R |
| `test_flow_target_matching.py::test_restclient_builder_base_url_joins_relative_uri` | P, R |
| `test_flow_target_matching.py::test_restclient_builder_uses_value_property_and_compose_override` | P, R |
| `test_flow_target_matching.py::test_root_module_jpa_repository_implementation_is_reached_through_service` | D, P, R |
| `test_flow_target_matching.py::test_runtime_dependency_datasource_config_applies_to_application` | D, P, R |
| `test_flow_target_matching.py::test_target_context_path_is_used_only_for_matching` | P, R |
| `test_flow_target_matching.py::test_trailing_slash_is_not_assumed_equivalent_for_target_mapping` | P, R |
| `test_flow_target_matching.py::test_unknown_property_service_does_not_invent_candidate` | P, R |
| `test_flow_target_matching.py::test_unset_service_url_uses_unique_property_service_as_candidate` | P, R |
| `test_flow_target_matching.py::test_uri_builder_appends_path_before_existing_query` | P, R |
| `test_flow_target_matching.py::test_validator_rejects_entry_api_outside_caller_service` | P, R |
| `test_flow_target_matching.py::test_validator_rejects_target_api_outside_target_service` | P, R |
| `test_java_call_evidence.py::test_declared_field_injection_uses_literal_qualifier_and_primary` | D, P, R |
| `test_java_call_evidence.py::test_source_receiver_uses_explicit_field_and_local_scope` | D, P, R |
| `test_jdbc_access.py::test_accessor_is_not_execution_but_chained_execute_is` | D, P, R |
| `test_jdbc_access.py::test_driver_manager_dynamic_url_does_not_fall_back_to_default_datasource` | D, P, R |
| `test_jdbc_access.py::test_driver_manager_url_targets_its_own_database` | D, P, R |
| `test_jdbc_access.py::test_dynamic_datasource_annotation_selects_named_jdbc_target` | D, P, R |
| `test_jdbc_access.py::test_jdbc_call_gets_one_edge_per_possible_configured_database` | D, P, R |
| `test_jdbc_access.py::test_jdbc_connection_and_statement_assigned_after_declaration` | D, P, R |
| `test_jdbc_access.py::test_jdbc_template_query_emits_api_database_access_with_sql_evidence` | D, P, R |
| `test_jdbc_access.py::test_prepared_statement_emits_one_edge_at_execution_not_connection` | D, P, R |
| `test_jdbc_access.py::test_qualified_raw_datasource_does_not_resolve_to_unrelated_primary` | D, P, R |
| `test_jdbc_access.py::test_qualified_template_without_bean_mapping_keeps_dynamic_databases_as_candidates` | D, P, R |
| `test_jdbc_access.py::test_query_method_with_insert_returning_is_write` | D, P, R |
| `test_jdbc_access.py::test_reassigned_connection_does_not_keep_stale_datasource_origin` | P, R |
| `test_jdbc_access.py::test_static_query_omits_comment_and_literal_values` | D, P, R |
| `test_jdbc_access.py::test_text_block_sql_and_nested_get_jdbc_operations_are_detected` | D, P, R |
| `test_jdbc_access.py::test_unreached_jdbc_candidates_with_same_host_keep_distinct_ports` | D, I, P, R |
| `test_jdbc_access.py::test_unreached_jdbc_execution_keeps_service_database_edge_without_entry_api` | D, I, P, R |
| `test_jdk_http_client.py::test_builder_reuse_uses_state_at_each_build` | R |
| `test_jdk_http_client.py::test_built_request_method_getter_does_not_change_builder` | R |
| `test_jdk_http_client.py::test_conditional_builder_uri_is_not_chosen_as_certain` | R |
| `test_jdk_http_client.py::test_copy_mutation_does_not_change_original_builder` | R |
| `test_jdk_http_client.py::test_copying_existing_request_does_not_assume_get_or_uri` | R |
| `test_jdk_http_client.py::test_dynamic_hostname_does_not_create_confirmed_endpoint` | R |
| `test_jdk_http_client.py::test_dynamic_query_preserves_constant_host_and_path` | R |
| `test_jdk_http_client.py::test_inline_jdk_request_uses_send_and_default_get` | P, R |
| `test_jdk_http_client.py::test_jdk_request_field_without_visible_builder_is_kept_unresolved` | R |
| `test_jdk_http_client.py::test_later_chained_builder_post_is_traced_at_send` | R |
| `test_jdk_http_client.py::test_local_client_request_and_builder_are_traced_at_send_async` | P, R |
| `test_jdk_http_client.py::test_local_string_url_is_resolved` | R |
| `test_jdk_http_client.py::test_local_uri_variable_is_resolved` | R |
| `test_jdk_http_client.py::test_request_assigned_after_declaration_and_custom_method_are_traced` | R |
| `test_jdk_http_client.py::test_single_return_local_uri_helper_is_resolved` | R |
| `test_jdk_http_client.py::test_unresolved_helper_url_keeps_confirmed_post` | P, R |
| `test_jdk_http_client.py::test_untransmitted_builder_and_non_jdk_send_are_ignored` | R |
| `test_jdk_http_client.py::test_value_property_resolves_jdk_destination` | R |
| `test_library_endpoints.py::test_a_boot2_adapter_without_its_own_http_security_keeps_form_login` | P, R |
| `test_library_endpoints.py::test_a_condition_the_repository_does_not_set_keeps_the_controller_with_an_issue` | P, R |
| `test_library_endpoints.py::test_actuator_boot_versions` | P, R |
| `test_library_endpoints.py::test_actuator_custom_endpoint_and_explicit_controller_wins` | P, R |
| `test_library_endpoints.py::test_actuator_default_exposes_health_and_discovery_page` | P, R |
| `test_library_endpoints.py::test_actuator_list_shutdown_read_only_unknown_and_yaml_list` | P, R |
| `test_library_endpoints.py::test_actuator_management_port_root_base_path_and_disabled` | P, R |
| `test_library_endpoints.py::test_actuator_star_exposure_base_path_exclude_and_sensitive` | P, R |
| `test_library_endpoints.py::test_authorization_server_from_gradle_kotlin_dsl` | P, R |
| `test_library_endpoints.py::test_auto_configuration_condition_reads_the_active_profile` | P, R |
| `test_library_endpoints.py::test_auto_configuration_switched_off_by_property_or_excluded` | P, R |
| `test_library_endpoints.py::test_commented_out_and_test_only_dependencies_register_nothing` | P, R |
| `test_library_endpoints.py::test_data_rest_annotation_path_unexported_and_plain_repository` | P, R |
| `test_library_endpoints.py::test_data_rest_association_resources` | P, R |
| `test_library_endpoints.py::test_data_rest_crud_search_hidden_base_path_root_and_profile` | P, R |
| `test_library_endpoints.py::test_default_scan_misses_other_packages_and_auto_configuration_turns_on` | P, R |
| `test_library_endpoints.py::test_enable_annotation_imports_controller` | P, R |
| `test_library_endpoints.py::test_error_page_excluded_on_the_application_annotation` | P, R |
| `test_library_endpoints.py::test_error_page_for_spring_mvc_only` | P, R |
| `test_library_endpoints.py::test_library_apis_pass_the_sensitive_rule_contract` | P, R |
| `test_library_endpoints.py::test_no_application_class_means_no_library_apis` | R |
| `test_library_endpoints.py::test_profile_controller_filtered_with_explicit_profiles` | P, R |
| `test_library_endpoints.py::test_security_boot_default_chain` | P, R |
| `test_library_endpoints.py::test_security_custom_login_page_and_oauth2` | P, R |
| `test_library_endpoints.py::test_security_disabled_form_login_and_logout` | P, R |
| `test_library_endpoints.py::test_springdoc_disabled_and_springfox` | P, R |
| `test_library_endpoints.py::test_springdoc_disabled_by_profile_with_explicit_profiles` | P, R |
| `test_library_endpoints.py::test_springdoc_paths_and_ui` | P, R |
| `test_priority_source_evidence.py::test_callee_protection_is_retained_but_is_not_a_local_handler_override` | A, P, R |
| `test_priority_source_evidence.py::test_change_method_is_a_source_declaration_even_without_database_execution[DeleteMapping-DELETE]` | A, P, R |
| `test_priority_source_evidence.py::test_change_method_is_a_source_declaration_even_without_database_execution[PatchMapping-PATCH]` | A, P, R |
| `test_priority_source_evidence.py::test_change_method_is_a_source_declaration_even_without_database_execution[PutMapping-PUT]` | A, P, R |
| `test_priority_source_evidence.py::test_class_protection_and_local_permission_both_survive_without_invented_override` | A, P, R |
| `test_priority_source_evidence.py::test_composed_access_keeps_meta_definition_and_actual_usage_separate` | A, P, R |
| `test_priority_source_evidence.py::test_database_operations_are_bound_to_their_actual_entry_api` | D, P, R |
| `test_priority_source_evidence.py::test_empty_or_unsupported_access_does_not_emit_anonymous_permission[@AnonymousAllowed]` | P, R |
| `test_priority_source_evidence.py::test_empty_or_unsupported_access_does_not_emit_anonymous_permission[@CustomAccessPolicy]` | P, R |
| `test_priority_source_evidence.py::test_empty_or_unsupported_access_does_not_emit_anonymous_permission[]` | P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@DenyAll-DenyAll-arguments5]` | A, P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@PermitAll-PermitAll-arguments0]` | A, P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@PreAuthorize("isAuthenticated()")-PreAuthorize-arguments2]` | A, P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@PreAuthorize("permitAll()")-PreAuthorize-arguments1]` | A, P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@RolesAllowed("OPERATOR")-RolesAllowed-arguments4]` | A, P, R |
| `test_priority_source_evidence.py::test_explicit_access_declarations_retain_arguments_and_source[@Secured("ROLE_OPERATOR")-Secured-arguments3]` | A, P, R |
| `test_priority_source_evidence.py::test_filter_chain_policy_is_not_claimed_to_be_supported_by_compact_worker` | A, P, R |
| `test_priority_source_evidence.py::test_generated_openapi_is_explicitly_the_same_code_source` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[declared_at-value4]` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[declared_at-value5]` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[items-None]` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[schema_version-future-unsupported]` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[scope-None]` | A, P, R |
| `test_priority_source_evidence.py::test_invalid_optional_access_provenance_is_rejected[scope-global_effective]` | A, P, R |
| `test_priority_source_evidence.py::test_jdbc_unknown_sql_and_unbound_write_do_not_invent_api_write_evidence` | D, I, P, R |
| `test_priority_source_evidence.py::test_nullable_and_custom_legacy_access_remain_valid_without_permission_inference[None]` | P, R |
| `test_priority_source_evidence.py::test_nullable_and_custom_legacy_access_remain_valid_without_permission_inference[access1]` | P, R |
| `test_priority_source_evidence.py::test_nullable_and_custom_legacy_access_remain_valid_without_permission_inference[access2]` | P, R |
| `test_priority_source_evidence.py::test_optional_access_explicit_null_arguments_and_lines_are_valid[None]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_explicit_null_arguments_and_lines_are_valid[arguments1]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_explicit_null_arguments_and_lines_are_valid[arguments2]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_metadata_preserves_sensitive_decisions_and_legacy_input` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_rejects_null_source_file_in_both_validators[declared_at]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_rejects_null_source_file_in_both_validators[source]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_requires_explicit_nullable_arguments_in_both_validators` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[arguments-value1]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[declared_at.extra-unexpected]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[declared_at.file-/Api.java]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[declared_at.file-src\\Api.java]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[name-]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[source.file-C:/Api.java]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[source.file-]` | A, P, R |
| `test_priority_source_evidence.py::test_optional_access_type_and_path_boundaries_match_both_validators[source.line-True]` | A, P, R |
| `test_priority_source_evidence.py::test_parse_and_source_failures_are_visible_alongside_empty_access` | P, R |
| `test_priority_source_evidence.py::test_route_interface_access_is_distinct_from_implementation_handler_access` | A, P, R |
| `test_priority_source_evidence.py::test_same_family_override_inputs_preserve_scope_without_computing_auth[isAuthenticated()-permitAll()]` | A, P, R |
| `test_priority_source_evidence.py::test_same_family_override_inputs_preserve_scope_without_computing_auth[permitAll()-isAuthenticated()]` | A, P, R |
| `test_priority_source_evidence.py::test_unresolved_security_expression_is_not_a_literal_permission` | A, P, R |
| `test_privacy_flows.py::test_call_graph_reaches_implementation` | D, P, R |
| `test_privacy_flows.py::test_entity_members_and_non_person_name` | P, R |
| `test_privacy_flows.py::test_flows_pass_the_sensitive_rule_contract` | D, P, R |
| `test_privacy_flows.py::test_lombok_getters_and_logger_try_blocks_and_responses` | P, R |
| `test_privacy_flows.py::test_privacy_flows_through_calls_and_request_data` | D, P, R |
| `test_privacy_flows.py::test_saved_rule_marks_a_field_sensitive` | P, R |
| `test_profile_paths.py::test_dev_and_prod_profiles_give_their_own_path_and_parameter` | P, R |
| `test_profile_paths.py::test_profile_declared_in_configuration_is_used` | P, R |
| `test_profile_paths.py::test_profile_group_members_follow_the_group` | P, R |
| `test_profile_paths.py::test_properties_win_over_yaml_in_the_same_profile` | P, R |
| `test_profile_paths.py::test_the_profile_listed_last_wins` | P, R |
| `test_profile_paths.py::test_without_known_profiles_a_profile_dependent_path_stays_unresolved` | P, R |
| `test_routing_declaration.py::TestScanRequestDeclaration::test_a_declared_file_connects_the_outside_path_to_the_service` | P, R |
| `test_routing_declaration.py::TestScanRequestDeclaration::test_the_request_declaration_replaces_the_repository_file` | P, R |
| `test_routing_declaration.py::TestScanRequestDeclaration::test_without_a_declaration_the_file_is_not_read` | P, R |
| `test_routing_exposure.py::EndToEnd::test_nginx_edge_to_spring_service` | P, R |
| `test_scan_dto_properties.py::test_dto_fields_include_inheritance_and_merge_jackson_accessors` | P, R |
| `test_scan_dto_properties.py::test_inference_preserves_uncertain_or_override_media_types[other_files0-@PostMapping("/orders")]` | P, R |
| `test_scan_dto_properties.py::test_inference_preserves_uncertain_or_override_media_types[other_files1-@PostMapping("/orders")]` | P, R |
| `test_scan_dto_properties.py::test_inference_preserves_uncertain_or_override_media_types[other_files2-@PostMapping(path="/orders", consumes=Types.CUSTOM, produces=Types.CUSTOM)]` | P, R |
| `test_scan_dto_properties.py::test_inference_preserves_uncertain_or_override_media_types[other_files3-@PostMapping(path="/orders", headers="Content-Type=application/xml")]` | P, R |
| `test_scan_dto_properties.py::test_jackson_split_accessors_can_explicitly_preserve_one_direction` | P, R |
| `test_scan_dto_properties.py::test_model_attribute_keeps_fields_filtered_only_from_json_bodies` | P, R |
| `test_scan_dto_properties.py::test_plain_dto_body_appears_in_openapi_with_evidenced_mvc_json_defaults[build.gradle.kts-dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }]` | P, R |
| `test_scan_dto_properties.py::test_plain_dto_body_appears_in_openapi_with_evidenced_mvc_json_defaults[pom.xml-build0]` | P, R |
| `test_scan_dto_properties.py::test_same_nested_dto_has_separate_request_and_response_fields` | P, R, T |
| `test_scan_field_enrichment.py::test_active_profile_overrides_default_dynamic_primary` | D, I, P, R |
| `test_scan_field_enrichment.py::test_dynamic_datasource_multiple_targets_do_not_choose_master_by_name` | D, P, R |
| `test_scan_field_enrichment.py::test_dynamic_datasource_with_explicit_profile_resolves_unique_database` | D, I, P, R |
| `test_scan_field_enrichment.py::test_dynamic_datasource_without_selected_profile_stays_unresolved` | D, P, R |
| `test_scan_field_enrichment.py::test_dynamic_response_header_stays_unknown` | P, R |
| `test_scan_field_enrichment.py::test_mapping_path_variable_without_handler_argument_is_in_inventory` | P, R |
| `test_scan_field_enrichment.py::test_optional_and_required_multipart_parts_keep_required_body` | P, R |
| `test_scan_field_enrichment.py::test_pageable_expands_to_spring_query_parameters` | P, R |
| `test_scan_field_enrichment.py::test_payload_method_named_content_type_does_not_set_response_media` | P, R |
| `test_scan_field_enrichment.py::test_qualified_pageable_uses_prefixed_query_names` | P, R |
| `test_scan_field_enrichment.py::test_request_param_file_is_multipart_body_not_query_parameter` | P, R |
| `test_scan_field_enrichment.py::test_response_entity_content_type_constant_reaches_openapi` | P, R |
| `test_scan_field_enrichment.py::test_response_entity_local_variable_keeps_declared_status_and_header` | P, R |
| `test_scan_field_enrichment.py::test_unannotated_project_object_is_model_attribute_query_parameter` | P, R |
| `test_scan_field_enrichment.py::test_unannotated_simple_types_are_optional_query_parameters` | P, R |
| `test_scan_field_enrichment.py::test_unannotated_spring_authentication_subclass_is_not_query_parameter` | P, R |
| `test_scan_mapping_regressions.py::test_ambiguous_global_advices_do_not_pick_arbitrary_status` | P, R |
| `test_scan_mapping_regressions.py::test_ambiguous_static_wildcard_constant_is_unresolved` | P, R |
| `test_scan_mapping_regressions.py::test_caught_exception_does_not_reach_controller_response` | P, R |
| `test_scan_mapping_regressions.py::test_class_mapping_without_leading_slash_is_served_under_slash` | P, R |
| `test_scan_mapping_regressions.py::test_compose_environment_overrides_configuration_property_without_guessing` | I, P, R |
| `test_scan_mapping_regressions.py::test_controller_catch_around_service_call_prevents_exception_response` | P, R |
| `test_scan_mapping_regressions.py::test_controller_graph_follows_local_method_and_method_reference` | P, R |
| `test_scan_mapping_regressions.py::test_controller_local_exception_handler_precedes_global_advice` | P, R |
| `test_scan_mapping_regressions.py::test_declared_restclient_call_without_handler_keeps_unknown_entry` | R |
| `test_scan_mapping_regressions.py::test_declared_spring_media_type_constants_reach_inventory_and_openapi` | P, R |
| `test_scan_mapping_regressions.py::test_different_handlers_with_same_mapping_keep_both_and_omit_openapi_operation` | P, R |
| `test_scan_mapping_regressions.py::test_duplicate_simple_dto_names_follow_imported_package` | P, R |
| `test_scan_mapping_regressions.py::test_exception_class_response_status_applies_without_handler` | P, R |
| `test_scan_mapping_regressions.py::test_exception_handler_can_handle_declared_supertype` | P, R |
| `test_scan_mapping_regressions.py::test_exception_handler_without_declared_type_uses_parameter_type` | P, R |
| `test_scan_mapping_regressions.py::test_imported_constants_resolve_by_declaring_type` | P, R |
| `test_scan_mapping_regressions.py::test_local_handler_wins_even_if_global_advice_selector_is_unresolved` | P, R |
| `test_scan_mapping_regressions.py::test_mapping_annotation_with_space_before_arguments` | P, R |
| `test_scan_mapping_regressions.py::test_mapping_arrays_keep_template_braces_and_deduplicate_same_declaration` | P, R |
| `test_scan_mapping_regressions.py::test_non_ascii_class_name_gives_a_valid_schema_name` | P, R |
| `test_scan_mapping_regressions.py::test_non_ascii_schema_names_keep_distinct_dto_fields` | P, R |
| `test_scan_mapping_regressions.py::test_openapi_declares_route_variable_even_when_handler_does_not_bind_it` | P, R |
| `test_scan_mapping_regressions.py::test_path_variable_not_in_route_keeps_the_scan_and_the_api` | P, R |
| `test_scan_mapping_regressions.py::test_reachable_service_exception_uses_global_advice_response` | P, R |
| `test_scan_mapping_regressions.py::test_request_mapping_method_array_uses_declared_methods` | P, R |
| `test_scan_mapping_regressions.py::test_request_mapping_static_imported_method_is_not_unrestricted` | P, R |
| `test_scan_mapping_regressions.py::test_response_entity_numeric_and_dynamic_statuses` | P, R |
| `test_scan_mapping_regressions.py::test_response_entity_static_branches_keep_distinct_statuses_and_absent_body` | P, R |
| `test_scan_mapping_regressions.py::test_response_entity_status_choice_keeps_both_declared_statuses` | P, R |
| `test_scan_mapping_regressions.py::test_response_entity_unknown_branch_does_not_turn_into_only_ok` | P, R |
| `test_scan_mapping_regressions.py::test_response_status_exception_preserves_explicit_and_unknown_status` | P, R |
| `test_scan_mapping_regressions.py::test_response_status_supports_static_import_and_code_attribute` | P, R |
| `test_scan_mapping_regressions.py::test_response_status_uses_method_and_controller_class_declarations` | P, R |
| `test_scan_mapping_regressions.py::test_restclient_chain_can_have_configuration_before_uri` | P, R |
| `test_scan_mapping_regressions.py::test_restclient_chains_keep_each_method_and_uri_together` | P, R |
| `test_scan_mapping_regressions.py::test_restclient_direct_uri_constant_resolves_external_endpoint` | P, R |
| `test_scan_mapping_regressions.py::test_restclient_unresolved_url_keeps_call_without_fake_destination` | P, R |
| `test_scan_mapping_regressions.py::test_restclient_uri_builder_uses_declared_configuration_property` | P, R |
| `test_scan_mapping_regressions.py::test_root_source_and_config_share_one_application_module` | P, R |
| `test_scan_mapping_regressions.py::test_same_qualified_constant_in_different_modules_stays_in_module_scope` | P, R |
| `test_scan_mapping_regressions.py::test_same_qualified_dto_in_different_modules_has_separate_definitions` | P, R |
| `test_scan_mapping_regressions.py::test_same_status_body_variant_is_not_erased_from_openapi` | P, R |
| `test_scan_mapping_regressions.py::test_throws_declaration_alone_does_not_add_exception_response` | P, R |
| `test_scan_mapping_regressions.py::test_unannotated_multipart_file_with_declared_consumes_is_request_body` | P, R |
| `test_scan_mapping_regressions.py::test_unresolved_api_type_issue_keeps_source_location` | P, R |
| `test_scan_mapping_regressions.py::test_unresolved_spring_placeholder_is_not_emitted_as_openapi_path` | P, R |
| `test_scan_mapping_regressions.py::test_uri_builder_path_uses_constant_and_simple_dynamic_segment` | P, R |
| `test_scan_mapping_regressions.py::test_value_placeholder_resolves_declared_property_without_guessing_runtime_value` | P, R |
| `test_scan_mapping_regressions.py::test_void_handler_exception_adds_response_without_crashing` | P, R |
| `test_scan_pipeline.py::test_a_history_rate_limit_does_not_fail_the_scan` | I, P, R |
| `test_scan_pipeline.py::test_api_history_shares_git_fetches_for_handlers_in_one_file` | H, P, R |
| `test_scan_pipeline.py::test_api_history_survives_handler_parameter_type_change` | H, P, R |
| `test_scan_pipeline.py::test_api_last_change_is_unknown_after_ambiguous_merge` | P, R |
| `test_scan_pipeline.py::test_api_provenance_does_not_call_a_file_rename_api_creation` | P, R |
| `test_scan_pipeline.py::test_api_provenance_uses_codeowners_and_only_handler_changes` | H, P, R |
| `test_scan_pipeline.py::test_context_path_is_server_not_inventory_path` | P, R |
| `test_scan_pipeline.py::test_feign_annotation_url_resolves_default_and_compose_override` | N, P, R |
| `test_scan_pipeline.py::test_feign_annotation_url_takes_precedence_over_configured_url` | N, P, R |
| `test_scan_pipeline.py::test_feign_configured_url_takes_precedence_over_name` | N, P, R |
| `test_scan_pipeline.py::test_feign_configured_url_uses_active_profile_override` | N, P, R |
| `test_scan_pipeline.py::test_feign_name_is_kept_unresolved_without_inventing_a_host` | P, R |
| `test_scan_pipeline.py::test_feign_name_matches_one_declared_service_as_candidate` | P, R |
| `test_scan_pipeline.py::test_feign_unresolved_declared_url_does_not_fall_back_to_name[@FeignClient(name="target-service")-caller_config1]` | N, P, R |
| `test_scan_pipeline.py::test_feign_unresolved_declared_url_does_not_fall_back_to_name[@FeignClient(name="target-service", url="${MISSING_URL}")-]` | N, P, R |
| `test_scan_pipeline.py::test_gateway_root_wildcard_keeps_root_prefix` | R |
| `test_scan_pipeline.py::test_http_client_and_gateway_route_have_separate_edges` | P, R |
| `test_scan_pipeline.py::test_inherited_interface_and_superclass_mappings_from_fixture` | A, G, I, N, P, R, T |
| `test_scan_pipeline.py::test_inventory_validator_rejects_invalid_api_provenance` | P, R |
| `test_scan_pipeline.py::test_lb_gateway_uri_matches_one_declared_service_as_candidate` | P, R |
| `test_scan_pipeline.py::test_mapping_media_type_is_not_mistaken_for_api_path` | P, R |
| `test_scan_pipeline.py::test_native_config_server_classpath_applies_named_client_config` | P, R |
| `test_scan_pipeline.py::test_openapi_path_constraint_collision_is_reported` | P, R |
| `test_scan_pipeline.py::test_outbound_addresses_follow_the_active_profile` | P, R |
| `test_scan_pipeline.py::test_profile_specific_service_name_is_not_selected_as_runtime_name` | P, R |
| `test_scan_pipeline.py::test_single_service_implementation_reaches_http_call` | P, R |
| `test_scan_pipeline.py::test_spring_compose_scan_builds_three_contract_artifacts` | D, N, P, R |
| `test_scan_pipeline.py::test_static_repository_query_is_sanitized_and_has_source` | D, P, R |
| `test_scan_pipeline.py::test_unreadable_repository_query_is_marked_unresolved` | D, P, R |
| `test_scan_pipeline.py::test_unresolved_config_does_not_create_fake_database_node` | P, R |
| `test_scan_pipeline.py::test_validator_rejects_missing_route_contract_field` | R |
| `test_scan_pipeline.py::test_webclient_get_uri_is_recorded_as_http_call` | P, R |
| `test_scan_pipeline.py::test_webclient_inline_create_joins_relative_uri` | P, R |
| `test_scan_pipeline.py::test_webclient_static_base_url_joins_relative_uri` | P, R |
| `test_scan_pipeline.py::test_zuul_route_from_named_native_config_targets_unique_service` | P, R |
| `test_scan_sensitive_contract.py::test_gateway_route_with_unknown_payload_does_not_break_classification` | P, R |
| `test_scan_sensitive_contract.py::test_generated_scan_can_be_classified` | P, R |
| `test_scan_sensitive_contract.py::test_scan_contract_rejects_placeholder_as_http_path` | P, R |
| `test_scan_sensitive_contract.py::test_unresolved_feign_base_url_does_not_break_classification` | P, R |
| `test_sensitive_boundaries.py::test_canonical_path_variants_retain_labels_and_type_conflicts` | P, R |
| `test_sensitive_boundaries.py::test_duplicate_api_occurrences_keep_own_hints_and_mapper_labels` | P, R |
| `test_sensitive_boundaries.py::test_invalid_producer_values_and_cross_scan_inputs_still_fail` | P, R |
| `test_sensitive_boundaries.py::test_null_status_variants_are_not_duplicate_statuses` | P, R |
| `test_sensitive_boundaries.py::test_same_api_generated_hint_is_not_donated_between_declarations` | P, R |
| `test_sensitive_boundaries.py::test_same_status_variants_validate_and_do_not_share_generated_hints` | P, R |
| `test_sensitive_boundaries.py::test_scheduled_extraction_is_independent_of_json_object_order` | P, R |
| `test_sensitive_boundaries.py::test_small_quantum_does_not_drop_later_apis_or_unresolved_declarations` | P, R |
| `test_sensitive_boundaries.py::test_whole_unresolved_response_does_not_crash_mapper_projection` | P, R |
| `test_sensitive_context.py::test_context_decisions_keep_source_paths_and_reach_mapper_without_business_names` | P, R |
| `test_sensitive_generalization.py::test_review_counterexamples_pass_through_actual_pipeline` | P, R |
| `test_sensitive_p0.py::test_contract_error_has_safe_location_without_source_value` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[node]` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[plain_path]` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[resolved]` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[rules]` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[scan]` | P, R |
| `test_sensitive_p0.py::test_http_setting_exception_keeps_core_validation[schema]` | P, R |
| `test_sensitive_p0.py::test_optional_diagnostic_never_hides_integrity_errors[node]` | P, R |
| `test_sensitive_p0.py::test_optional_diagnostic_never_hides_integrity_errors[repo]` | P, R |
| `test_sensitive_p0.py::test_optional_diagnostic_never_hides_integrity_errors[rules]` | P, R |
| `test_sensitive_p0.py::test_optional_diagnostic_never_hides_integrity_errors[scan]` | P, R |
| `test_sensitive_p0.py::test_optional_diagnostic_never_hides_integrity_errors[schema]` | P, R |
| `test_sensitive_p0.py::test_optional_flow_diagnostic_does_not_discard_field_results_or_change_input` | P, R |
| `test_sensitive_p0.py::test_other_invalid_diagnostic_locations_still_reject[/edges/0/database/query/statement]` | P, R |
| `test_sensitive_p0.py::test_other_invalid_diagnostic_locations_still_reject[/edges/0/entry_api/path]` | P, R |
| `test_sensitive_p0.py::test_other_invalid_diagnostic_locations_still_reject[/edges/99/database/query]` | P, R |
| `test_sensitive_p0.py::test_other_invalid_diagnostic_locations_still_reject[/nodes/missing]` | P, R |
| `test_sensitive_p0.py::test_unresolved_http_setting_preserves_original_and_classifies_all_apis` | P, R |
| `test_sensitive_target_reference.py::test_equal_target_and_call_are_accepted_and_original_is_preserved` | P, R |
| `test_sensitive_target_reference.py::test_target_identity_errors_are_still_rejected[api]` | P, R |
| `test_sensitive_target_reference.py::test_target_identity_errors_are_still_rejected[node]` | P, R |
| `test_sensitive_target_reference.py::test_target_identity_errors_are_still_rejected[repo]` | P, R |
| `test_sensitive_template_paths.py::test_disjoint_methods_continue_partial_without_rewriting_paths_or_hints` | P, R |
| `test_sensitive_template_paths.py::test_disjoint_methods_do_not_hide_other_integrity_errors[inventory]` | P, R |
| `test_sensitive_template_paths.py::test_disjoint_methods_do_not_hide_other_integrity_errors[reference]` | P, R |
| `test_sensitive_template_paths.py::test_disjoint_methods_do_not_hide_other_integrity_errors[scan]` | P, R |
| `test_sensitive_template_paths.py::test_later_path_cannot_overlap_a_previously_accepted_method` | P, R |
| `test_sensitive_template_paths.py::test_same_method_template_collision_still_rejects` | P, R |
| `test_sensitive_traversal.py::test_conflicting_reference_annotations_keep_outer_evidence_unresolved` | P, R |
| `test_sensitive_traversal.py::test_declared_body_root_format_is_not_lost_at_projection` | P, R |
| `test_sensitive_traversal.py::test_deep_finite_field_is_classified_and_reaches_mapper` | P, R |
| `test_sensitive_traversal.py::test_existing_classifier_metadata_guard_is_visible_in_api_coverage` | P, R |
| `test_sensitive_traversal.py::test_more_than_fifty_thousand_fields_do_not_starve_the_last_api` | P, R |
| `test_sensitive_traversal.py::test_same_definition_keeps_person_context_at_each_use_site` | P, R |
| `test_sensitive_traversal.py::test_structural_cache_does_not_mutate_source_or_merge_response_evidence` | P, R |
| `test_spring_forms.py::test_add_path_prefix_applies_to_controllers_its_predicate_matches` | P, R |
| `test_spring_forms.py::test_controller_implementing_a_generated_interface` | P, R |
| `test_spring_forms.py::test_data_rest_controllers_exchange_and_composed_stereotypes` | P, R |
| `test_spring_forms.py::test_generated_controllers_register_the_spec_without_a_source_controller` | P, R |
| `test_spring_forms.py::test_gradle_expand_resources_are_read_as_built` | P, R |
| `test_spring_forms.py::test_gradle_settings_below_the_repository_root` | P, R |
| `test_spring_forms.py::test_plain_auto_configuration_entry_interface_defaults_and_interface_constants` | P, R |
| `test_spring_forms.py::test_router_function_builder_and_predicate_forms` | D, P, R |
| `test_spring_forms.py::test_unreadable_path_prefix_is_reported_not_guessed` | P, R |
| `test_spring_forms.py::test_webflux_base_path_is_the_server_url` | P, R |
| `test_spring_golden_fixtures.py::test_spring_fixture_output_is_unchanged[spring_build_evidence]` | R |
| `test_spring_golden_fixtures.py::test_spring_fixture_output_is_unchanged[spring_shop]` | A, G, I, N, P, R, T |
| `test_taint_accuracy.py::test_a_lambda_that_logs_a_personal_value_is_a_flow` | P, R |
| `test_taint_accuracy.py::test_a_lambda_without_personal_values_stays_complete` | P, R |
| `test_taint_accuracy.py::test_a_request_map_handed_on_whole_is_not_complete` | P, R |
| `test_taint_accuracy.py::test_a_superclass_chain_deeper_than_read_is_not_complete` | P, R |
| `test_taint_accuracy.py::test_a_value_carried_to_the_next_loop_iteration_is_followed` | P, R |
| `test_taint_accuracy.py::test_aggregate_taint_precision` | D, P, R, T |
| `test_taint_accuracy.py::test_an_argument_a_resolver_fills_is_not_request_data` | P, R, T |
| `test_taint_accuracy.py::test_custom_rule_sensitivity` | P, R |
| `test_taint_accuracy.py::test_direct_param_to_log` | P, R |
| `test_taint_accuracy.py::test_http_outbound_sink` | P, R |
| `test_taint_accuracy.py::test_multihop_to_database` | D, P, R |
| `test_taint_accuracy.py::test_non_person_precision` | P, R |
| `test_taint_accuracy.py::test_real_repository_patterns` | D, P, R, T |
| `test_taint_accuracy.py::test_request_bag_source` | P, R |
| `test_taint_accuracy.py::test_response_sink` | P, R |
| `test_taint_accuracy.py::test_switch_cases_and_for_each_variables_are_followed` | P, R |
| `test_taint_accuracy.py::test_values_in_an_array_reach_the_logger` | P, R |

## 4. 빠진 테스트

- `tests/code_worker/test_java_call_evidence.py::test_source_selects_an_exact_overload_and_keeps_unknown_call_ambiguous`: d51cce8에서 이미 삭제됨(낡은 항목)
- `tests/code_worker/test_jdbc_access.py::test_join_query_does_not_claim_only_one_of_multiple_tables`: 2015e42에서 삭제·대체
- `tests/code_worker/test_jdbc_access.py::test_unrelated_get_connection_and_execute_update_are_not_jdbc`: 71f7572에서 삭제·대체
- `tests/code_worker/test_scan_pipeline.py::test_api_first_change_is_when_mapping_was_added_to_existing_method`: 1b27bd8에서 삭제(first_change를 더 채우지 않음)
- `tests/code_worker/test_scan_pipeline.py::test_api_first_change_tracks_current_route_after_path_change`: 1b27bd8에서 삭제(first_change를 더 채우지 않음)
- `tests/code_worker/test_scan_pipeline.py::test_api_provenance_is_unknown_without_complete_history`: 1b27bd8에서 삭제
- `tests/code_worker/test_scan_pipeline.py::test_multiple_service_implementations_are_not_resolved_to_one_target`: d51cce8 전에 test_multiple_service_implementations_are_all_followed로 바뀜(낡은 항목)

## 5. 새로 기록한 테스트 (파일별 수)

| 파일 | 수 |
|---|---|
| test_kotlin_taint.py | 166 |
| test_php_privacy.py | 113 |
| test_spring_security_rules.py | 82 |
| test_java_taint_patterns.py | 70 |
| test_php_laravel.py | 53 |
| test_node_privacy.py | 46 |
| test_kotlin_native.py | 38 |
| test_node_scan.py | 37 |
| test_node_taint_hard.py | 32 |
| test_node_contracts.py | 26 |
| test_php_scan.py | 25 |
| test_jpa_direct_access.py | 23 |
| test_node_compiler_flow.py | 23 |
| test_php_symfony.py | 20 |
| test_taint_accuracy.py | 20 |
| test_mybatis_access.py | 19 |
| test_php_slim.py | 19 |
| test_kotlin_router_dsl_shapes.py | 18 |
| test_kotlin_failure_isolation.py | 16 |
| test_node_fastify.py | 15 |
| test_library_endpoint_pairs.py | 14 |
| test_library_models.py | 13 |
| test_node_workflow_evidence.py | 13 |
| test_sql_statement_details.py | 13 |
| test_kotlin_implicit_receiver.py | 12 |
| test_kotlin_top_level_functions.py | 12 |
| test_node_database_deployment.py | 12 |
| test_node_fastify_factories.py | 12 |
| test_nest_swagger_setup.py | 11 |
| test_next_app_router.py | 11 |
| test_kotlin_http_client_calls.py | 10 |
| test_node_fastify_shapes.py | 10 |
| test_privacy_flows.py | 10 |
| test_sensitive_p0.py | 10 |
| test_call_resolution_source.py | 9 |
| test_jdbc_access.py | 9 |
| test_compiler_plugin_calls.py | 8 |
| test_gateway_login_rules.py | 8 |
| test_kotlin_spring.py | 8 |
| test_next_handler_evidence.py | 8 |
| test_nginx_container_paths.py | 8 |
| test_config_repository.py | 6 |
| test_gateway_payload.py | 6 |
| test_kotlin_compiler_symbols.py | 6 |
| test_kotlin_java_pairs.py | 6 |
| test_kotlin_new_syntax.py | 6 |
| test_scan_pipeline.py | 6 |
| test_database_metadata.py | 5 |
| test_kotlin_external_type_extensions.py | 5 |
| test_kotlin_java_constant_mapping.py | 5 |
| test_node_database_kind.py | 5 |
| test_node_fastify_round4.py | 5 |
| test_node_flow_origins.py | 5 |
| test_kotlin_constructed_values_and_base_url.py | 4 |
| test_kotlin_error_responses.py | 4 |
| test_nest_request_versions.py | 3 |
| test_node_fastify_real.py | 3 |
| test_eval_report.py | 2 |
| test_library_endpoints.py | 2 |
| test_node_fastify_auth_evidence.py | 2 |
| test_service_names.py | 2 |
| test_spring_forms.py | 2 |
| test_upload_source_reader.py | 2 |
| test_definition_names.py | 1 |
| test_generic_evidence.py | 1 |
| test_java_call_evidence.py | 1 |
| test_kotlin_ci_proof.py | 1 |
| test_node_dependency_sources.py | 1 |
| test_node_express_versions.py | 1 |
| test_profile_paths.py | 1 |
| test_routing_declaration.py | 1 |
| test_routing_exposure.py | 1 |
| test_scan_dto_properties.py | 1 |
| test_scan_sensitive_contract.py | 1 |
| test_sql_result_mapping.py | 1 |

## 6. 재현 방법

1. 출력 저장: d51cce8과 44a2b2a에서 같은 테스트 파일을 `GOLDEN_DUMP=<dir>` 플러그인으로 실행해 scan_snapshot·analyze 결과를 저장한다.
2. 비교: 두 결과의 JSON 경로를 비교한다.
3. 원인 커밋: 대표 테스트 하나로 `git bisect run`을 돌려 처음으로 바뀐 커밋을 찾는다.

## 7. 이후 변경 (1d4167f)

CI(Linux)에서 처음 검사했을 때 8건이 달라 다시 기록했다.
- deep_flow 6건: 테스트가 만드는 jar의 create_system 값이 OS마다 달랐다. 값을 고정했다.
- kotlin_ci_proof 1건: 도구가 없는 PC에서 실패한 실행의 digest였다. 항목을 삭제했다.
- spring_shop 표본 1건: 테스트가 입력 파일을 정렬해 넘기게 했다. digest는 그대로다.
