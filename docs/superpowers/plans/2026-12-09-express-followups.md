# Express followups implementation plan

> **For agentic workers:** Use superpowers:subagent-driven-development to execute the tasks below sequentially. The user explicitly authorized implementation, tests and separate commits on feat/express; do not push, merge or create another PR.

**Goal:** Complete the eleven agreed increments with evidence-backed behavior and one commit per increment.

**Architecture:** Reuse the source index, abstract evaluator, schema reader and existing Inventory/OpenAPI contracts. Preserve unknown for unsupported paths. Never execute scanned applications or infer authentication enforcement solely from middleware names.

**Tech Stack:** Python, tree-sitter JavaScript/TypeScript, pytest, existing JSON Schema contracts.

## Execution and verification

For every task, add the public scan regression first, run it and confirm the expected failure, implement, rerun the focused file, review spec compliance, then review correctness. Commit only the task's files after checks pass. Related authentication failures, mixed unresolved alternatives and scope ambiguity must have negative tests.

Broader check after shared schema changes and at the end:

```sh
.venv/bin/python -m pytest tests/code_worker/test_node*.py tests/code_worker/test_next*.py tests/code_worker/test_ir_baseline.py -q
git diff --check
```

Use the same command on final state. Snapshot differences require manual explanation; do not regenerate baselines merely to pass tests.

## 1. Explicit generic key arguments

- [x] Implement source argument bindings, verify 102 focused / 576 regression tests, review and commit.
- Commit: `8ef9c1b fix: TypeScript 제네릭 키 인덱스 접근 타입 분석 누락 수정`.

## 2. Generic default arguments

Completed: 126 focused and 600 regression tests passed; spec and correctness reviews approved.

- [x] Tests: `tests/code_worker/test_node_express_generic_indexed_types.py`.
- [x] Modify `scan/node/engine/node_schema.py` under `apps/code-worker/src/sade_code_worker`.
- [x] Bind omitted defaults in declaration scope and in parameter order; explicit arguments win. Retain original default AST and earlier parameter bindings. Constraints are not defaults; unknown/unbound/cyclic defaults remain unknown.
- Regression source: `type Value<T = User, K extends keyof T = keyof T> = T[K]`; `Value` must include number and nullable string. `Value<User, 'id'>` must be number. `K = 'id' | undefined` must not silently narrow.
- [x] Run focused generic/indexed/keyof tests, review, commit `fix: TypeScript 생략된 타입 인자에 제네릭 기본값 적용`.

## 3. Validation schema syntax

Implemented and verified: 57 focused/contracts and 631 regression tests. Express now reuses existing request_schemas metadata to preserve OpenAPI required; Inventory contract remains unchanged. Static computed masks are accepted only when the existing evaluator resolves their finite boolean values.

- [x] Add `tests/code_worker/test_node_express_validation_shapes.py`.
- [x] Modify `node_schema.py` Zod object modifiers and `scan/node/convert.py` existing request schema metadata handoff.
- [x] Support finite boolean masks for `.partial({name:true})` and `.required({name:true})`, preserving other fields' required state; reject incomplete/dynamic masks conservatively. Preserve no-argument forms.
- Regression: `z.object({id:z.string(),email:z.string()}).partial({email:true})` must keep id required. A mask targeting an unknown field must not erase requirements.
- [x] Run focused validation + Node contracts, review, commit `feat: Express 검증 스키마 분석 지원 문법 확대`.

## 4. Common validation helpers

Implemented and verified: 81 focused/contracts and 655 regression tests. Source body/query argument provenance is limited to three helper calls. Actual library methods and source middleware locations take precedence; detached, reassigned, spread and bound callables do not establish request validation. FuncV.is_bound is private evaluator provenance, not an output schema field.

- [x] Extend the public validation-shape tests.
- [x] Modify `node_express.py` / `node_handler.py` only at the source schema handoff.
- [x] Reproduce a missed imported/source wrapper around a validation schema; follow the actual returned middleware parameter binding and request location. Existing direct `validate(schema)` and segmented objects should not be reimplemented. Do not assign body/query from a helper name alone.
- Reproduced regression source: `function parseData(schema,data){return schema.parse(data)}; app.post('/items',(req,res)=>res.json(parseData(schema,req.body)));` leaves the body unresolved. Follow argument provenance and known source schema bindings for body/query; an opaque external forwarding function must not become confirmed validation.
- [x] Run validation and Node contracts, review, commit `feat: Express 공통 검증 헬퍼의 요청 스키마 전달 흐름 분석`.

## 5. Validation input/output types

Implemented and verified: 58 public direction cases, 89 focused/contracts and 718 Node/Next/IR/scan-sensitive tests. Explicit Express directions and genuine Zod type utilities preserve legacy defaults elsewhere. Awaited consumption is propagated per expression, including native Promise.all and ternary results; unsupported factory receivers, promises, bindings and parser mutations cannot confirm parsed response data.

- [x] Add direction-specific regression fixtures in the validation tests.
- [x] Modify schema/parser handoffs to distinguish known input/output for Zod transform/pipe/coercion. Support source-provable transforms first; unknown callbacks retain unknown output, never the untransformed type as confirmed output.
- Regression: `z.string().transform(v => v.length)` keeps string input and produces numeric output when used by parse then response. Side-effecting or opaque transform callbacks remain unknown output.
- [x] Verify request, response, evidence and OpenAPI; run schema regressions, review, commit `fix: 검증 스키마 변환 전후의 요청·응답 타입 구분`.

## 6. Passport registrations and extractors

Implemented and verified: 193 focused auth/contracts and 790 Node/Next/IR/sensitive tests. Direct top-level registrations use constructor-time extractor snapshots and actual Passport receiver/package identity; cross-file registrations require unconditional source load evidence. Mutations and copied uncertain arrays cannot establish transport. Callback control-flow proof remains independent of unavailable transport details. No secret option values are exported.

- [x] Add `tests/code_worker/test_node_express_passport_strategies.py`.
- [x] Add a bounded registration model alongside `express_auth.py`, using the evaluator/index rather than regex-only matching.
- [x] Connect `passport.use(name?, new JwtStrategy({jwtFromRequest: extractor}, verify))` to `authenticate(name)`. Confirm strategy package, same Passport instance, registration ambiguity/order, supported header/cookie extractors and alternate extractor OR semantics. Unsupported/dynamic extractors produce no invented scheme. Existing bare jwt-name behavior remains unchanged without registration proof.
- Regression: custom strategy name with fromAuthHeaderAsBearerToken produces Bearer; pure cookie extractor produces cookie apiKey; alternatives produce OR; conflicting registrations remain unresolved.
- [x] Run Express auth/OpenAPI tests, review, commit `feat: Passport 전략 설정과 토큰 추출기를 OpenAPI 인증 방식에 반영`.

## 7. Authentication error forwarding

Implemented and verified: 122 targeted Passport tests and 813 broad Node/Next/IR/sensitive tests. Private operation error contexts conservatively cover route, mount and chain registrations; only proven terminal/forwarding synchronous handlers close an error path. Reassigned bindings and truncated array membership cannot prove closure. Public response/privacy metadata stays separate.

- [x] Extend `test_node_express_passport_callback.py`.
- [x] Modify `passport_callback.py` and the error middleware handoff.
- [x] Model returned `next(err)` as an error transition, confirming rejection only when every applicable ordered error handler prevents normal continuation. Terminal response/default Express error behavior may be used when proven; a handler calling `next()` must not become mandatory authentication.
- Regression callback: `if(err) return next(err); if(!user) return res.sendStatus(401); next();`; terminal rejection and swallowing-error variants must differ conservatively.
- [x] Run callback/auth tests, review, commit `feat: Express 인증 콜백의 오류 전달과 오류 처리 흐름 분석`.

## 8. Passport login callbacks

Implemented and verified: 238 focused authentication/contracts and 859 Node/Next/IR/sensitive tests. Login completion owns success, and a private registration context separates error closure from stale or unproven wrapper identity. Optional missing-user dispatch remains optional; premature dispatch and unsupported callback effects stay unknown.

- [x] Extend callback tests and `passport_callback.py`.
- [x] Follow `req.logIn(user, callback)` / `req.login` success and failure branches; no success before completion, no acceptance of unread callback effects.
- Regression: user missing =>401, login failure=>terminal error, login success=>next. Calling next before completion stays unknown.
- [x] Run callback/auth tests, review, commit `feat: Passport 로그인 콜백의 인증 성공·실패 흐름 분석`.

## 9. Authentication source helpers and async callbacks

Implemented and verified: 255 focused authentication/contracts and 881 Node/Next/IR/sensitive tests. Returned pure predicate helpers use source identity, declaration stability and argument bindings; async helpers require explicit await and primitive boolean results. Async authentication callbacks reuse proven guard/login ordering. Effectful helpers, detached work and unknown throw/catch recovery remain unknown.

- [x] Extend callback tests and callback/source-analysis modules.
- [x] Follow bounded source helper calls with argument binding, returned/awaited flow and try/catch ordering; reject opaque/detached asynchronous work. Do not execute callbacks or assume any async return completes authentication.
- Regression: returned project helper with identical guard order keeps required; await pure/source-resolved helper can be followed; detached helper or unknown throw/catch remains unknown.
- [x] Run callback/auth regressions, review, commit `feat: Express 인증 헬퍼와 비동기 콜백 분석 지원`.

## 10. Static route registration patterns

Implemented and verified: 47 public registration tests and 928 Node/Next/IR/sensitive tests. Finite literal tables (including static source imports/aliases) reduce into directly created Express routers using source callbacks with linear registration/return bodies. Source-origin checks reject factory-produced promises in all three roles. Unsupported callbacks are not speculatively replayed; unresolved mounts reuse existing diagnostics. Generic function interpretation and baselines remain unchanged.

- [x] Add `tests/code_worker/test_node_express_registration_patterns.py`.
- [x] Extend bounded evaluation in `node_eval.py` for finite route tables registered through Array.reduce (with a known initial accumulator). Existing Object.entries/keys, literal concatenation, for-of and common array callbacks already work; do not reimplement them.
- [x] Preserve incomplete membership when the existing array_iter 200-item budget truncates map/filter results. Moved forward and fixed as a Task 7 safety dependency: filtered error handlers and a 201-item strategy array must not lose a recovery/anonymous path. Public regressions pass.
- Regression: finite method/path/handler table must register only declared routes; unknown entries/loop bounds remain unresolved with no fabricated route.
- [x] Run Express routing and IR baselines, review, commit `feat: Express 설정 참조와 라우트 등록 패턴 분석 확대`.

## 11. Captured Express deployment routes

Implemented and verified: 5 registration capture tests, 54 focused Python tests and 939 Node/Next/IR/sensitive tests. Express implicit HEAD uses the effective GET handler, explicit HEAD takes precedence, and all-method capture expands the shared eight-method whitelist while reporting partial coverage. Existing trusted receipt correlation and capture-only unknown-field contracts are reused.

- [x] Existing Node registered_routes/route_collection matching and source-missing-route fallback are already implemented. Reuse these contracts; improve `deploy/integrations/node/frameworks.mjs` Express capture for implicit HEAD on GET and `.all()` methods, and add Express capture/end-to-end receipt regressions. Mark unrepresentable method coverage partial rather than claiming complete coverage.
- [x] Link only matching service/environment/revision captures. Preserve source routes and provenance; captured method/path does not prove fields or authentication. Add source-missing registered Express routes only through existing unknown-field contracts.
- Regression: matching Express capture fills a missing route with unknown auth/types; wrong service/revision does not; duplicate matching method/path retains source fields.
- [x] Run deployment/capture/Node contract tests and final broader check, review, commit `feat: Express 배포 라우트 등록정보로 코드 분석 결과 보완`.

## 12. Final regression integration

Full code-worker verification found five failures: an old z.infer required-field expectation still assumes schema input, and four shadow checks show the Express recorder drops existing authentication evidence. Correct the explicit input/output fixture and carry the existing evidence through the Express IR recorder, without changing snapshots or inventing auth judgments. Rerun focused and full suites, review, then commit the integration correction separately.

- [x] Corrected the fixture to use explicit z.input/z.infer directions, retained computed auth_evidence in ExpressRecorder, and added a mount-scoped optional/unknown shadow regression. 110 focused and all 3,445 code-worker tests passed (82 skipped, 4 expected failures, 11 subtests passed); no snapshots changed. Spec and quality reviews approved.

## Completion

- [x] All eleven task commits and one final regression integration correction are complete. Final code-worker suite: 3,445 passed, 82 skipped, 4 expected failures, 11 subtests passed. Both Node integration files: 6 passed. Baseline snapshots remain unchanged. Keep feat/express and the existing checkout; no push or merge without a new explicit request.
