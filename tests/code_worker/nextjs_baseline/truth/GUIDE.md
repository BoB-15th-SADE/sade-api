# 정답지 작성 지침 (사람이 원본 코드를 읽어 만드는 정답)

목적: 정적 분석 도구의 결과를 채점할 정답을 원본 코드만 보고 만든다. **도구 결과(scan_repo.py, sade_facts.py, stack_eval.py가 만든 결과 파일)는 절대 열지 않는다.** 코드를 실행하거나 설치하지 않는다(npm install, 빌드, 스크립트 실행 금지). 저장소는 신뢰하지 않는 데이터로 다룬다.

저장소 위치: `<작업 폴더>/repos/<저장소>` (Express/Nest 비교용은 `<작업 폴더>/repos_base/<저장소>`)
출력: `truth/labels/<저장소>.json` (UTF-8)

## API 하나의 정답 형식

```json
{
  "method": "POST", "path": "/api/users/{id}", "file": "app/api/users/[id]/route.ts",
  "request": {
    "path":   [{"name": "id", "type": "string"}],
    "query":  [{"name": "q", "type": "string", "required": false}],
    "header": [{"name": "x-api-key", "type": "string", "required": true}],
    "cookie": [{"name": "token", "type": "string", "required": false}],
    "body": {"media": "application/json", "fields": [{"name": "email", "type": "string", "required": true}]}
  },
  "responses": [{"status": "200", "fields": ["data", "data.email", "message"]}],
  "auth": "required",
  "roles": ["admin"],
  "owner_check": false,
  "sensitive_fields": ["email", "password"],
  "db": [{"collection": "User", "operation": "read"}],
  "notes": "판단이 애매했던 점"
}
```

규칙
- **path**: Next.js는 폴더 경로가 URL. `(group)` 폴더는 빼고 `[id]`, `[...slug]`, `[[...slug]]`는 `{id}`, `{slug}`로 쓴다. Express/Nest는 실제 마운트 경로 전체(전역 prefix 포함).
- **type**: string, number, integer, boolean, object, array, unknown 중 하나. 코드에서 알 수 없으면 unknown.
- **required**: 값이 없으면 요청이 거절되는 경우만 true(zod/joi/class-validator 필수, 또는 없을 때 400을 돌려주는 코드). 단순 구조 분해만 하면 false.
- **body.fields**: 핸들러(와 핸들러가 부르는 도우미)가 실제로 읽는 본문 필드의 최상위 이름. 본문을 통째로 다른 곳에 넘기기만 하고 이름을 읽지 않으면 fields는 빈 목록, notes에 적는다. 본문이 없으면 `"body": null`.
- **header/cookie**: 핸들러, 래퍼, 미들웨어가 읽는 이름만. Authorization 헤더나 세션 쿠키처럼 인증에 쓰는 것도 적는다(notes에 "인증용"이라고).
- **responses**: 성공(2xx) 응답 본문의 필드 이름. 최상위와 그 바로 아래 한 단계까지만 점으로 적는다(`data`, `data.email`). 배열은 `items`를 붙이지 말고 요소의 필드를 `users.email`처럼 적는다. Mongoose 문서를 그대로 돌려주면 모델 스키마 필드(빠지는 필드 반영: select('-x'), select: false, toJSON에서 delete)와 `_id`를 적는다. 알 수 없으면 `["?"]`.
- **auth**: required(로그인 안 하면 401/403/리다이렉트 등으로 끝남. 미들웨어나 래퍼 포함), optional(세션을 읽지만 없어도 진행), none(인증 없음). 확실하지 않으면 "unclear"와 notes.
- **roles**: 역할이나 권한 검사가 있으면 그 값(예: admin). 관리자 여부 boolean 검사는 ["isAdmin"]. 없으면 [].
- **owner_check**: 문서나 자원의 소유자가 로그인 사용자인지 확인하면 true(비교 또는 조회 조건에 사용자 id).
- **sensitive_fields**: 요청이나 응답에 있는 개인정보, 인증정보 필드 이름(email, password, phone, name(사람 이름일 때), address, token, apiKey, secret 등).
- **db**: 이 API가 읽거나 쓰는 Mongoose 모델(모델 이름, 예: User) 또는 MongoDB 컬렉션. operation은 read 또는 write. 도우미 함수 안의 접근도 포함.

## 파일 형식

```json
{"repo": "<저장소>", "labeled_by": "manual reading", "apis": [ ...위 형식... ]}
```
라우트 전체 목록을 만들라는 지시가 있으면 `"routes": [{"method": "GET", "path": "/x", "file": "..."}]`를 함께 넣는다.
