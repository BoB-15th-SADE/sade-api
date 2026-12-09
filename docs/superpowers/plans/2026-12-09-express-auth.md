# Express authentication implementation plan

**Goal:** Populate the existing authentication evidence contract, preserve optional authentication semantics, and publish matching OpenAPI security in three commits.

**Architecture:** Reuse the source credential reader used by Next.js with opt-in Express request/response/next semantics. Add a small Express policy adapter for known library middleware and ordered mount/route middleware. Keep unread policies unknown. Reuse the common artifact builder for OpenAPI.

**Tech stack:** Python, tree-sitter JavaScript/TypeScript, pytest, existing JSON Schema contracts.

1. Add `tests/code_worker/test_node_express_auth.py` to exercise required/optional/anonymous/unknown, library options, source guards, middleware order, and mounted scope. Run it and confirm missing `auth_evidence` failures. Implement `engine/express_auth.py`, connect it in `node_express.py`, and extend `next_auth.py` only behind an Express flag. Validate inventory/flow/OpenAPI contracts and Node/Next regressions. Commit `feat: Express 인증 판정 결과를 기존 auth_evidence에 기록`.
2. Add regressions asserting optional middleware stays in declarations but leaves confirmed access, including constant-bound options and mixed required/optional middleware. Confirm failures. Preserve optional policy in middleware descriptors and filter optional authentication in `convert.access`. Re-run focused and Node contract tests. Commit `fix: Express 선택 인증 미들웨어가 필수 접근 통제로 기록되는 문제 수정`.
3. Add OpenAPI regressions for required, optional, anonymous, unknown, multiple schemes, custom token readers, and contract validation. Confirm failures. Transfer policy-backed security through `convert_operation` and reuse/extend `_openapi_security` for multiple requirements without inferring a bearer scheme from a raw header read. Run Node/Next/priority regressions, review the diff, and commit `fix: Express OpenAPI에 인증 요구사항과 보안 스킴 반영`.

Run tests with `.venv/bin/python -m pytest -q <test paths> --tb=short`; run `git diff --check` before each commit. Work on the user-selected `feat/express` branch. Do not push or change unrelated schemas, UI, type inference, or dynamic route discovery.
