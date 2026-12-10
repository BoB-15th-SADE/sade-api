# Express evaluation followups implementation plan

> **For agentic workers:** Use superpowers:subagent-driven-development sequentially. The user explicitly authorized all eighteen increments, tests and individual commits. Root or its explicitly delegated controller reviews and commits. Do not push, merge, edit frozen evidence or choose either deferred product policy.

**Goal:** Improve source-backed Express analysis in eighteen separately reviewable increments.

**Architecture:** Reuse the evaluator, request/source frames, existing model/library abstractions, routing IR and output contracts. Preserve unresolved states when proof is missing. Never execute scanned applications or infer types, authentication or privacy solely from names.

**Tech Stack:** Python, tree-sitter JS/TS, pytest, existing JSON Schema and synthetic Node fixtures.

## Execution constraints

- Starting branch: feat/express; base commit: 4004725. Continue the user-selected checkout.
- Latest user instruction prioritizes Tasks 11 → 12 → 13 only before continuing the remaining backlog. Complete and review these increments, then wait for user direction. Split large items into independently reviewable subcommits; keep unsupported syntax unknown/partial instead of broadening an increment indefinitely.
- Product paths below are relative to apps/code-worker/src/sade_code_worker unless explicitly prefixed. Resolve the existing projection/contract entry points before changing them.
- For each step: reproduce the supported missing case (or verify a behavior already corrected), add meaningful positive and negative regressions, implement minimally, run focused checks, spec review, then correctness review, and commit the exact message below.
- Root and its explicitly delegated controller own this plan. Implementation workers must not change it or commit files. Only one implementation worker mutates source at a time.
- Protected gold: ../output/codescan-ground-truth/nodejs_microservice-feba5ab. JSON SHA256: 85bc798584adffbdda4bdac27f4cf2a5ee5bdb4cecfa691c22fa39882441bc2c.
- Protected old run: ../output/codescan-evaluation/nodejs_microservice-feba5ab/runs/bfaa89fb1af3, including scanner_source and all stored results. Verify existing manifests before and after.
- Current base in-memory observations: 21 APIs, 18 unknown + 3 anonymous; zero Authorization request fields; 64 database edges with resolved destinations across three nodes; seven HTTP calls with no final receiver; one privacy flow. These are not replacements for the preserved old evaluation.
- Whole-suite gate: .venv/bin/python -m pytest tests/code_worker apps/analysis-worker/tests -q; base 4156 passed, 167 skipped, 4 xfailed, 11 subtests passed. Do not regenerate snapshots to hide regressions.
- Commit baseline-preserving plan with Task 1; record evidence and commit IDs in each subsequent task section.
- Product-policy exclusions: no blanket sensitive candidate promotion and no new database connection/business-I/O classification policy.

## Tasks

### 1. 환경 설정과 DB 연결 회귀

**Commit:** `test: 중첩 Node 서비스의 환경 설정과 DB 연결 회귀 검증`

**Files / entry points:** `tests/code_worker/test_node_environment_regressions.py; scan/node/settings.py; scan/node/engine/node_index.py`

Two nested Express services use an aliased dotenv config with a NODE_ENV-derived path, exported PORT/DB_URL and separate Mongo hosts. Assert requested dev profiles and service-local connection identity; missing prod configuration remains unresolved without using dev defaults. Production changes only for an independently reproduced residual defect.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Commit: `9e3201c`. Verified: 3 new public regressions, 75 focused tests; historical pre-4004725 entry selection fails all three. Spec and quality reviews approved; negative cases explicitly retain unresolved business query entry edges. Product source unchanged.

### 2. CommonJS 소스 함수 연결

**Commit:** `fix: CommonJS 헬퍼와 this 메서드의 소스 연결 누락 수정`

**Files / entry points:** `tests/code_worker/test_node_commonjs_helpers.py; scan/node/engine/node_eval.py; scan/node/engine/node_index.py`

Reproduce the real export shape: module.exports.GeneratePassword=async(p,s)=>bcrypt.hash(p,s); module.exports.ValidatePassword=async(p,h,s)=>await this.GeneratePassword(p,s)===h. Preserve actual CommonJS lexical this and exported source identity through destructured aliases. ESM this, reassigned exports, unrelated instances and opaque callbacks must not borrow that identity.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Commit: `8a0f81a`. Verified: 50 public CommonJS regressions and 433 focused checks, including wrapper lexical this, actual normal-function receivers, scoped exports, property/whole replacement and mutation-aware call caching. Spec and quality reviews approved; whole suite: 4209 passed, 167 skipped, 4 xfailed, 11 subtests passed. Frozen evidence unchanged.

### 3. 헬퍼 요청 헤더

**Commit:** `fix: Express 헬퍼 내부 요청 헤더의 추출·전파 누락 수정`

**Files / entry points:** `tests/code_worker/test_node_express_helper_headers.py; scan/node/engine/node_handler.py`

Follow UserAuth(req,res,next) to ValidateSignature(req) and req.get(Authorization). Retain the originating request and actual header read source. Test get/header/member and renamed parameters, recursion/depth limits and detached unrelated requests; reuse existing header syntax.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Commit: `c700fba`. Verified: 42 public header regressions; 181 related focused checks; root 125 header/IR checks and whole suite 4251 passed, 167 skipped, 4 xfailed, 11 subtests passed. Spec and quality reviews approved. Frozen target in-memory check: 21 APIs and Authorization request fields on all 11 protected APIs, auth labels unchanged (18 unknown + 3 anonymous). Middleware explicitly read Authorization/Cookie fields are retained. Only two reviewed machine snapshot locations in express_shop changed for its source-proven Authorization read; handwritten answers, metrics, frozen gold and old evaluation remain unchanged. Header traversal is bounded to three helper levels; unsupported effects and source identities stay unresolved.

### 4. 비동기 인증 결과

**Commit:** `feat: Express 비동기 인증 헬퍼의 검증 결과와 접근 흐름 연결`

**Files / entry points:** `tests/code_worker/test_node_express_helper_auth.py; scan/node/engine/express_helper_auth.py; scan/node/engine/express_auth.py; scan/node/engine/node_handler.py`

Track const ok=await ValidateSignature(req); if(ok)return next(); return res.status(403).json(...). Resolve actual source and verifier provenance, not helper spelling. Missing/invalid credentials reject. Unawaited promises, recovery catches, reassignment, early dispatch and unread callbacks cannot prove required.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Commit: `22d8ed1`. Verified: 66 new public authentication regressions; 383 related focused checks; controller independently ran 108 authentication/header checks and the whole suite: 4317 passed, 167 skipped, 4 xfailed, 11 subtests passed. Final spec and quality reviews approved. Actual frozen target read in memory: 21 APIs, 11 required / 3 anonymous / 7 unknown; no old artifacts were overwritten. The new bounded JWT proof requires a confirmed, unpatched Express 4 application, awaited source helpers and original request/response semantics. Helpers are bounded to three levels, candidate/namespace walks to 2000/10000 nodes with the existing evaluator budget. Unsafe argument effects, namespace changes, prior framework-object mutations (including rebound aliases), getters and serialization effects remain unknown; observed evidence is preserved. A literal Authorization header requirement is represented as apiKey rather than assuming a Bearer prefix. Frozen gold and old-run tree hashes independently unchanged.

### 5. 업무 오류와 인증 오류

**Commit:** `fix: Express 업무 오류 전달과 인증 실패 흐름 구분`

**Files / entry points:** `tests/code_worker/test_node_express_business_errors.py; scan/node/engine/next_auth.py; scan/node/engine/express_auth.py`

A signup handler whose business call catch forwards next(err) without reading access credentials can remain anonymous. A credential guard error whose handler resumes normal dispatch stays unknown. Login password processing is endpoint business logic rather than an existing access-credential requirement. Reuse error context proofs.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Verified: 59 new public business-error regressions; 409 related focused checks with 11 subtests; controller independently ran 167 business/authentication/header checks and the whole suite: 4376 passed, 167 skipped, 4 xfailed, 11 subtests passed. Final spec and quality reviews approved. Only an unchanged lexical caught-error binding forwarded through the owned original next function may defer opacity. The deferred anonymous path additionally requires supported, stable calls and non-callable data arguments; unresolved callbacks, source/native/library mutations, custom serializers, prior framework/input mutations and custom response methods remain unknown. The same ordered context constrains OpenAPI security completeness. Existing unsupported constructors and model/query higher-order paths remain conservative: the final frozen-target observation is 21 APIs, 11 required / 3 anonymous / 7 unknown. The earlier intermediate 8-anonymous / 2-unknown observation is obsolete and must not be reported as the final result. Frozen gold and old-run tree hashes independently unchanged. No new evaluation run was written.

Commit: `8f16126`. Task 5 was completed before the user resumed all remaining work. Tasks 6–18 now proceed in small increments.

### 6. 서비스 반환 타입

Execution increments: 6a follows a consumed async service result through a simple source object wrapper and destructured response; 6b separately preserves opaque normal return alternatives if independently reproduced; 6c gives resolved source methods priority over name-only get/filter-style library heuristics. Keep constructor, callback and library expansions outside these increments. Record the exact supported grammar and meaningful regressions per subcommit.

**Commit:** `feat: Express 서비스 함수의 객체 반환 타입 전파 보강`

**Files / entry points:** `tests/code_worker/test_node_service_returns.py; scan/node/engine/node_handler.py`

Follow await service.method(), returned object wrappers and destructured data into res.json. Preserve nested source frames and async consumption. Opaque returns, detached/unawaited promises and shadowed bindings remain unknown; raw req.body reads do not gain invented runtime types or required flags.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

#### 6a. Pure object-wrapper actual arguments

- [x] Reproduced, implemented, focused checks, spec review, quality review, whole suite, commit.
- Commit: `9774f90` — `feat: Express 객체 래퍼 인자의 응답 타입 전파 보강`.
- Supported: consumed async service return through a pure source object wrapper or simple guard; actual arguments re-enter their caller frame at the call-site depth. Existing direct scalar/object identity returns remain supported.
- Unknown boundaries: shadowed/written parameters, changed arguments, unread wrapper/caller effects, caught throws, assignments and deep/recursive/unawaited values. No general effect/alias/CFG, source producer, ORM or library model was added. Source-method heuristics and opaque return alternatives remain separate.
- Validation: 15 new public regressions; 305 related focused checks; controller independently reran 15 and the whole suite: 4391 passed, 167 skipped, 4 xfailed, 11 subtests passed. Spec and quality reviews approved. Frozen gold/old-run full tree hashes unchanged.

#### 6b. Opaque normal return alternatives

- [x] Reproduced, implemented, focused checks, spec review, quality review, whole suite, commit.
- Commit message: `fix: Express 미해결 반환 분기의 응답 타입 확정 방지`.
- Supported: explicit unresolved normal return alternatives keep the complete function result unresolved; more than six alternatives also remain unresolved. Existing all-known unions and explicit return annotations retain their priority. No CFG, implicit fallthrough, void or library support was added.
- Validation: 3 new public regressions; 272 related focused checks; independent spec 213 checks and quality 18 service-return checks approved. Root reran the whole suite: 4394 passed, 167 skipped, 4 xfailed, 11 subtests passed. Frozen gold 75 files and old-run 1765 files retain their full-tree hashes.

- [x] 6c: resolved source methods before name-only library heuristics.

6c verified: 15 new cases (source-name collisions and async/modified-call failures reproduced RED, plus native-method controls); service-return33 and related252 checks passed. Independent spec and quality reviews approved. Existing source FuncV/instance method inference runs before name-only get/filter/string/array heuristics. Per-call member-path writes and preceding namespace effects keep replaced/escaped methods unresolved without invalidating sibling exports, captured arrows or EV global state. Only literal static Object.assign keys are distinguished; no generic alias/CFG, constructor or callback support was added. Final whole-suite and protected-tree checks follow 6d.

- [x] 6d: independently reproduce and scope source-producer/hop-depth propagation; do not widen 6a for it.

- [x] 6d1: separate bounded source-call depth from the existing per-expression inference depth.
- [x] 6d2: allow source-proven pure data producers through caller-effect checks; retain opaque/mutated values as unknown.

6d1 verified: 6 new producer/budget cases, with the existing multi-hop wrapper failure reproduced RED; service-return/producer39 and related258 checks passed, independent spec/quality approved. A separate source-return counter limits nested source bodies to five and is restored with finally; each body retains the existing expression budget. Promise consumption behavior and return-alternative policy are unchanged. Caller/producer effect exceptions are deferred to 6d2. Final whole-suite and protected-tree checks follow 6d2.

6d2 verified: 9 new producer and safety cases, including RED reproduction of local sync/async producer propagation, wrapper chains, generator results and two unread parameter-default effects. Caller-effect exceptions accept only source-proven straight-line functions building closed literals/objects/arrays through local variables, supplied identifier parameters and bounded source calls. Captured values, mutation, opaque calls, getters/serializers, callbacks, constructors and omitted parameters remain outside that proof. Generator calls remain unresolved rather than using the generator body's return as the call result. Related267 checks and independent spec/quality reviews passed; quality review found the default-initializer effect gap, which was reproduced and fixed before approval.

Final 6c/6d validation: 30 new cases across these increments; whole worker suite 4498 passed, 167 skipped, 4 xfailed, 11 subtests passed (47.77s). Frozen gold75 and old-run1765 files retain their full-tree hashes. No target application was executed and no evaluation artifacts were rewritten. Commits: 6c `4335cdc`, 6d1 `e685baa`; 6d2 message `feat: 순수 소스 생성 함수의 반환값을 응답 래퍼까지 전파`.

### 7. Mongoose 모델 결과

**Commit:** `feat: Mongoose 조회·저장 결과의 모델 타입 전파 보강`

**Files / entry points:** `tests/code_worker/test_node_mongoose_results.py; scan/node/engine/node_schema.py; scan/node/engine/node_handler.py`

Resolve aliased imported models and query/document results: find arrays, findOne/findById nullable documents, new Model plus save document. Keep model output types separate from raw request input. Unrelated same-named methods and opaque/dynamic models remain unknown.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 8. Mongoose populate

**Commit:** `feat: Mongoose populate 참조 모델의 응답 타입 연결`

**Files / entry points:** `tests/code_worker/test_node_mongoose_populate.py; scan/node/engine/node_schema.py; scan/node/engine/node_handler.py`

Populate a source-declared address ref and known path only when the query is consumed. Model cardinality and nullability remain intact. Missing refs, dynamic paths, unresolved polymorphism and unpopulated ObjectIds must not become invented address objects.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 9. Mongoose 직렬화

**Commit:** `feat: Mongoose 직렬화 변환을 응답 스키마에 반영`

**Files / entry points:** `tests/code_worker/test_node_mongoose_serialization.py; scan/node/engine/node_schema.py; scan/node/engine/node_handler.py`

Apply source-provable toJSON/toObject field deletion and object changes only on the actual serialized model. Test password/salt deletion and independent raw documents. Unknown transforms remain partial instead of asserting either field exposure or guaranteed removal.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 10. 주소 문맥

**Commit:** `feat: 모델과 사용처 근거 기반 주소 필드 문맥 분석 보강`

**Files / entry points:** `tests/code_worker/test_sensitive_address_context.py; analysis/sensitive/rules.py; analysis/sensitive/extraction.py`

Preserve source-backed customer/address model and usage context for street/postalCode/city/country. Generic city/country and product/location metadata alone must not assert personal data. Keep declaration-unresolved and approved-rule policy unchanged; expose evidence without blanket candidate promotion.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 11. 프록시 주소 보존

**Commit:** `fix: Express 프록시 대상의 호스트와 포트 정보 보존`

**Files / entry points:** `tests/code_worker/test_gateway_routes.py; scan/node/gateway.py; scan/routing/__init__.py; shared routing contracts`

Keep scheme/host/port from proxy URLs through route rules and endpoint node identity. localhost:8001 and localhost:8003 remain distinct. Preserve explicit ports, IPv6 and unresolved values without changing existing name-based matching for other gateways.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Commit: `824891f`. Verified: 11 new endpoint regressions, 111 related focused checks; spec and quality reviews approved. Whole suite: 4405 passed, 167 skipped, 4 xfailed, 11 subtests passed. Express target scheme/full host/effective port survives to a distinct transport node; malformed addresses and incomplete HTTPS options stay skipped, credentials stay out of routing diagnostics. Service/network and receiver proof are explicitly deferred to Tasks 12/13. Frozen gold75 and old-run1765 tree hashes are unchanged.

### 12. 프록시 서비스 연결

**Commit:** `feat: 프록시 목적지와 서비스 포트 근거 연결`

**Files / entry points:** `tests/code_worker/test_node_proxy_services.py; scan/routing/__init__.py; scan/ir/links.py; scan/node/settings.py`

Match a proxy address to actual listen/config/deployment evidence with service-local port and network scope. Same localhost alone is insufficient; conflicting or absent port evidence remains ambiguous. Reuse existing target and routing rules.

- [x] 12a — `feat: Express listen 근거로 프록시 서비스 후보 표시`: selected startup app.listen address evidence and explicitly conditional localhost service candidates; transport endpoint preserved.

12a commit: `17eb5ac`. Verified: 14 new public regressions and 128 related focused checks; spec review independently passed 152 checks, quality review approved. Whole suite: 4419 passed, 167 skipped, 4 xfailed, 11 subtests passed. Only explicit top-level straight-line selected-entry listen calls are currently supported; actual source startup functions are reserved for 12c. One synthetic unit expectation intentionally changes name-only EXPOSED to UNKNOWN. Frozen gold75/oldrun1765 tree hashes unchanged.

- [x] 12b — `feat: 프록시 목적지와 서비스 포트 근거 연결`: confirm only when Compose network/address/port and compatible listener evidence agree.

12b commit: `20262f0`. Verified: 10 new public regressions; final controller focused gate 129 passed, independent final spec/quality gate 24 passed. Shared network, unique Compose DNS target and compatible selected source HTTP listen are required. Literal/loopback DNS aliases, network_mode, unresolved extends files, affected extra_hosts and unverified Compose/Dockerfile startup overrides cannot establish the proof. Other gateway/common host policy remains unchanged. This is static declaration linkage, not execution verification. Whole suite is deferred to final Task 13 as instructed. Frozen gold75 and old-run1765 full-tree hashes unchanged.

- [x] 12c — `feat: 선택된 Express 시작 함수의 listen 근거 추적`: preserve actual active source-call ancestry for straight-line startup functions only; conditional/opaque callbacks remain unsupported.

12c commit: `84c9e5a`. Verified: 5 new public regressions, 152 related focused checks; final independent spec/quality and controller gate 29 passed. Only actual active direct source calls with stable bindings, non-generator functions and straight-line ancestry (max3) establish a listener; `.on(error, callback)` is a post-listen subscription and its callback is not startup. Frozen source in-memory check: 21 APIs, 7 HTTP calls, three distinct localhost service candidates (customer8001/products8002/shopping8003), all shared-runtime network unverified. No preserved result files were written. Root runs final whole suite after 13c.

- [x] Spec/quality reviews and focused gates completed for each subcommit. Root owns the final whole-suite acceptance gate after 13c; its result is reported in chat.

### 13. 최종 수신 API

**Commit:** `feat: 게이트웨이 경로 재작성 후 최종 수신 API 연결`

**Files / entry points:** `tests/code_worker/test_node_proxy_receivers.py; scan/routing/routing_ir.py; scan/ir/links.py; scan/api_matching.py`

Connect customer/app-events to customer prefix receiver after stripping the gateway prefix. Keep original transport address and separate logical receiver evidence. Test all-method prefix boundaries, gateway chain cycles, ambiguous destinations, unknown rewrites and proxy rules not being business APIs.

- [x] 13a — `fix: Express 프록시 등록과 라이브러리별 경로 근거 검증`: actual selected registration, supported factories/options and library path semantics.

13a commit: `e60ce94`. Verified: 9 new public regressions; final controller focused gate 108 passed, final independent spec/quality 20 passed. Uses actual bound Express use events with selected straight-line registration proof, restricted factories/majors/options, explicit registration order, and conservative prior-handler conditions. EHP ignores target URL base; HPM2/3 preserve their distinct mount behavior, and fixed rewrite replacements retain slash characters verbatim. Factory/native namespace writes, casefold route overlap and non-path rewrite/userinfo output are excluded. The existing synthetic EHP base assertion was corrected to the verified library behavior. Frozen source in-memory scan still has three eligible proxy registrations and three network-unverified service candidates; no stored evaluation changed.

- [x] 13b — `feat: 게이트웨이 경로 재작성 후 최종 수신 API 연결`: separate logical receiver stage, only verified single-app destinations; preserve transport and direct target_api meaning.

13b commit: `7cc46ad`. Verified: 10 new public regressions; final controller/spec/quality gate 19 passed. Each actual HTTP method/path keeps its original transport/direct reference and receives a separate logical forwarding stage; strict source registration, single-app/port, path/method/case ambiguity, cycles and unknown middleware are guarded. Schema and Inventory-reference validation cover both receiver and explicitly conditional receiver_candidate. Pre-native-support frozen in-memory result: HTTP7 preserved, receiver confirmed0/candidate0, receiver_registration_unverified due to ordinary preceding middleware; 13b2 handles only the separately approved native subset. No stored result or gold files were changed. Root final whole-suite gate remains pending 13c.

- [x] 13b2 — `feat: Express 기본 미들웨어의 메서드별 통과 근거 분석`: stable actual express/cors identity, passive static parser options, default static only for non-GET/HEAD, and default cors only for non-OPTIONS. User callbacks, unknown options and unsupported methods stay unresolved; do not implement generic middleware execution.

13b2 commit: `1eb4ba7`. Verified: 4 new general fixtures (3 RED before implementation, existing negatives preserved), 122 focused checks; independent spec/quality 14 passed. Reuses actual ExtV/ObjV identity and existing mutation guards. Only literal limit/extended parser options, default static non-GET/HEAD and default cors non-OPTIONS contribute native method evidence; callbacks, unknown options and unsupported methods remain unresolved. Frozen source in-memory check: API21/HTTP7 unchanged, candidate7/confirmed0, full bundle validation passed. No sample-specific rules or stored evaluation changes.

- [x] 13c — `feat: 확정된 프록시 수신 API를 논리 매핑 연결에 반영`: consume confirmed receiver as a separate logical connection; candidate/unresolved transport must not become a service through hostname guessing.
- [x] Spec/quality reviews and focused tests per subcommit. Root runs the single final whole-suite gate and protected-tree verification after this implementation commit; results are reported in chat.

13c verified: 6 new mapper regressions and 1 UI regression, all RED before implementation. Final mapper/rules independent gate 215 passed; earlier backend OpenAPI snapshot and FlowEdge stage round-trip passed, frontend 122 passed, TypeScript/API generation/Korean checks passed. Confirmed receivers produce separately identified logical_receiver HTTP connections, never merged with direct calls or observed/count data. Existing physical/direct references and explicit address_services settings remain intact; transport preservation is edge-specific so ordinary calls sharing a code node retain their old policy. New refs participate in multiscan scope. Optional stage is preserved through backend/OpenAPI/frontend, with a minimal final-receiver label and no inherited call/log count. Translation change preserves original formatting. Final whole suite and protected-tree acceptance are delegated to Root after commit; no push, target-app execution or frozen evaluation edits.

13 integration follow-up: Root's final whole-suite gate found one existing Express 5 async-error privacy regression (4462 passed, 1 failed). `privacy.async_throws` also consumes gateway `_major`; 13a's strict proxy-only version parser had inadvertently changed that shared behavior. Restore the original shared parser and isolate the strict parser as `_proxy_major` for proxy factories. The unchanged failing test reproduced RED; privacy and all eight proxy test files now pass (109 tests). Root independently approved the minimal scope; quality review independently passed the unchanged async-error regression and ambiguous proxy-version guard (2 tests). Root's recheck at `ecd1d66` passed: 4463 passed, 167 skipped, 4 xfailed, 11 subtests passed; protected gold75/oldrun1765 hashes unchanged. No new support or policy changes.

### 14. 메모리 조작과 DB I/O

**Commit:** `fix: Mongoose 문서·배열 조작의 DB 접근 오탐 수정`

**Files / entry points:** `tests/code_worker/test_node_mongoose_memory_io.py; scan/node/flows.py`

Do not emit database I/O for document arrays push/splice/indexOf; retain document mutation for a later save. Real model.save, updateOne with $push and actual driver operations remain I/O. Do not globally blacklist a method spelling across all libraries.

- [x] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

Verified: 5 new public regressions, each reproduced RED; 111 related checks and independent spec/quality reviews passed. Whole code/analysis-worker suite: 4468 passed, 167 skipped, 4 xfailed, 11 subtests passed (46.70s). Only supported native memory methods on source-backed Mongoose document/array values are excluded. Constructor/query-result provenance distinguishes these from model statics and direct document custom methods; their existing write evidence remains. Reads, later save, atomic updates, source writers and other drivers retain their I/O edges. Privacy no longer treats the local push itself as a database sink; genuine atomic-write findings remain. Evaluator mutation state and the unsupported model taint propagation reserved for Task15 are unchanged.

Frozen 70-file source checked in memory only: API21, 29 distinct DB locations (including the unchanged 3 connection-initialization locations), 31 distinct entry-API/DB-location associations, zero memory-method DB edges. Gold75/oldrun1765 full-tree hashes unchanged; no stored evaluation, target-app/DB execution or push.

### 15. 요청 출처 taint

**Commit:** `fix: Express 요청 출처의 헬퍼·모델 간 taint 연결 누락 수정`

**Files / entry points:** `tests/code_worker/test_node_request_taint_helpers.py; scan/node/privacy.py`

Reproduce dropped request values through source helpers, objects, model construction and persistence, then repair exact missing handoff. Retain source/sink/conditions and partial reasons. Header logging and body storage must be distinguished from dead/opaque/detached paths.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 16. 변환 근거

**Commit:** `feat: 개인정보 흐름의 해시·JWT 변환 근거 기록 보강`

**Files / entry points:** `tests/code_worker/test_node_privacy_transforms.py; scan/node/privacy.py; privacy output contracts`

Reuse existing bcrypt/JWT models, retaining lineage and transformation evidence where supported by the output contract. Hashes are not plaintext storage; JWT signing is not encryption. Verify hash/compare, sign/verify/decode and unrelated library methods without changing sensitivity approval policy.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 17. DB 문서 출처 taint

**Commit:** `feat: DB 문서 필드에서 시작하는 개인정보 흐름 분석 지원`

**Files / entry points:** `tests/code_worker/test_node_database_origin_taint.py; scan/node/privacy.py; privacy source contracts`

Add explicit database-document-origin values from source-proven personal model fields, through population/serialization and response/log sinks. Preserve request-origin behavior, record source kind and conditions, and do not taint generic product fields or deleted/unknown fields as confirmed leaks.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

### 18. 최종 회귀와 재평가

**Commit:** `test: Express 평가 회귀와 단계별 연결 검증 보강`

**Files / entry points:** `tests/code_worker/test_express_evaluation_regressions.py; new evaluation run directory only`

Keep frozen gold, 70 source bytes and existing bfaa89f results unchanged. Run the same scan_snapshot, sensitive analyze/mapping and code_anonymous with the same dev profiles and defaults using the final scanner commit in a new run directory. Report API identity, auth coverage, names versus types, candidate versus confirmed sensitivity, HTTP stages, physical versus API-associated DB sites and request versus DB-origin taint separately; partial negative controls are not passes.

- [ ] Reproduce/verify, implement, focused tests, spec review, quality review, commit.

## Completion

- [ ] Eighteen increments accounted for, final independent integration review, whole-suite checks and frozen-manifest checks pass.
- [ ] New evaluation is attributable to an immutable scanner commit; prior results and gold untouched.
- [ ] Report commits, supported scope, tests and remaining conservative limitations. No push or merge.
