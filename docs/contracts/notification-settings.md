# 알림 연동

대시보드 **SADE AI → 설정 → 알림 연동**에서 메신저 연결 정보, GitHub 담당자 매핑 JSON,
SADE 접속 주소와 자동 알림 여부를 저장한다. 현재 구현된 전송기는 Slack 한 개다.
등록되지 않은 메신저를 선택하거나 저장할 수 없다. 설정 저장은 메시지를 보내지 않는다.

## 발송 흐름과 조건

새로운 P1 감지 → 알림 작업 등록 → 담당자·수신자 조회 → 공통 내용 구성 → 메신저별 서식·발송 순서다.
LLM은 호출하지 않으며 저장된 P1 규칙과 기존 점검 카탈로그를 사용한다.
새 API의 P1 또는 직전 최신 분석에서 P1이 아니었다가 P1이 된 경우가 대상이다.
기존 P1 유지, 알림을 끈 동안의 분석은 소급 발송하지 않는다. 담당자를 먼저 지정하고 분석한다.

분석 결과를 게시하는 트랜잭션에서 `notification_p1` 작업을 활성화된 메신저별로 `ops.jobs`에 등록한다.
게시가 실패하거나 오래된 분석이 최신 결과가 되지 못하면 작업도 남지 않는다.
백엔드의 별도 스레드가 처리하므로 추가 컨테이너는 필요 없다.
`SADE_NOTIFICATION_WORKER=0`으로 끌 수 있고, 이전 `SADE_SLACK_WORKER`는 호환 입력으로 지원한다.

발송 직전 전체 알림·개별 메신저 활성화 세대, 최신 P1 여부, 현재 담당자와 매핑을 재확인한다.
담당자 매핑이 없거나 대상이 외부 호출·게이트웨이 관측 행인 경우에는 생략 사유를 작업에 기록한다.
전체 알림이나 개별 메신저를 껐다 다시 켜면 이전 활성화 기간 작업은 보내지 않는다.

## API와 저장

- `GET /api/v1/notifications/settings`: 전체 알림 상태와 구현된 메신저 연결 상태
- `PUT /api/v1/notifications/settings`: `base_version`, `enabled`, `channels`, 선택적인
  `members_json`, `members_filename`, `dashboard_url`
- `channels.slack`: `enabled`, 선택적인 `credentials.bot_token` (`chat:write`, `im:write` 권한)
- `credentials` 생략: 기존 암호화 연결 정보 유지. 다른 메신저 항목 생략: 해당 설정 유지
- 자동 알림을 켜려면 활성 메신저가 있고 각 활성 메신저에 연결 정보와 수신 가능한 담당자가 있어야 한다.
- 응답에는 메신저별 `label`, `enabled`, `has_credentials`와 전체 담당자 수, 버전 등을 제공한다.
  토큰·암호문·매핑 원문은 반환하지 않는다. 오래된 버전은 409, 잘못된 입력은 422이다.

`ops.notification_settings`에는 전체 활성화 상태·버전·세대·담당자 JSONB·접속 주소를 저장한다.
`ops.notification_channels`에는 메신저별 상태·버전·세대와 `SADE_SECRET_KEY`로 암호화한 연결 정보를 저장한다.
JSON에는 토큰을 넣지 않는다. 로컬 계정 파일은 Git 저장소 밖에 보관한다.

## 담당자 JSON

```json
{
  "schema_version": 2,
  "users": {
    "developer-a": {
      "enabled": true,
      "destinations": {
        "slack": { "user_id": "U012ABC3456", "enabled": true }
      }
    }
  },
  "teams": { "my-org/backend": ["developer-a"] }
}
```

상위 키는 GitHub ID이며 사용자별 `destinations`에 구현된 메신저 수신 정보를 둔다.
메신저 전송기를 추가하면 같은 사용자의 `destinations`에 해당 메신저 항목을 추가할 수 있다.
사용자와 개별 수신 정보의 `enabled`는 생략 시 true이다. 비활성 사용자·수신 정보는 발송에서 제외한다.
GitHub 이름은 앞의 @를 제거하고 소문자로 정규화한다. 팀 구성원은 모두 users에 있어야 한다.
UTF-8 256 KiB, 사용자·팀 각각 1,000개, 전체 팀 구성원 항목 10,000개가 상한이다.
중복 JSON 키, 이름 중복, 알려지지 않은 필드·메신저, 잘못된 수신자 ID는 거부한다.
기존 `slack_user_id` 문서도 입력 경계에서 새 구조로 변환해 받는다.

## 메시지와 재시도

공통 `NotificationContent`는 제목·메서드·경로·GitHub 담당자·근거·조치 안내·상세 링크만 담는다.
Slack Blocks와 Slack 사용자 멘션은 공통 데이터에 넣지 않는다.

Slack 제목은 **[담당 API 점검 요청]**이며 대상, 담당자, 점검 근거, 조치 안내, 상세 보기 순서다.
구분선 없이 구역 사이 빈 줄 두 줄(줄바꿈 세 개)을 넣는다. 제목과 항목명은 굵게, 대상은 코드 서식이다.
상세 링크 문구는 **API 상세 화면 열기**이며 알림을 발생시킨 run_id에 고정한다.
주소가 없는 기존 설정은 링크를 생략한다.

`P1_EXTERNAL_HTTP_SENSITIVE`는 기존 점검 `3.5.3-1`(외부 API HTTPS 제공)에 연결된 고정 요약을 쓴다.
근거는 “민감정보가 포함된 평문 HTTP 전송이 관측됐습니다.”이며 조치 안내는
“해당 호출 구간의 HTTPS 적용 여부를 확인해 주세요.”,
“요청 및 응답에 불필요한 민감정보가 포함되는지 점검해 주세요.”이다.
`P1_URL_LONG_CREDENTIAL`은 `3.5.3-3`(토큰과 중요 데이터를 URL에 넣지 않음)의 조치 안내를 쓴다.
알 수 없는 안내는 생성하지 않는다. 서비스명·점검 번호·세부 관측 메타데이터는 상세 화면에서 확인한다.
원문 요청·응답, 자격증명 값, 요청·추적 ID는 보내지 않으며 링크 미리보기도 끈다.

`ops.notification_deliveries`의 `(job_id, channel, recipient_id)`로 발송 이력을 구분한다.
팀 구성원에게 각각 보내고 같은 메신저의 동일 수신자는 중복 제거한다.
성공한 수신자는 재시도하지 않으며, 다른 메신저의 실패는 독립된 작업으로 재시도한다.
일시적 오류와 제한 응답은 공통 큐의 재시도 정책을 따르고 전송기의 Retry-After보다 일찍 재시도하지 않는다.
인증·권한 오류는 반복하지 않는다. 실제 발송 여부가 불명확한 타임아웃은 중복될 수 있으며
작업 ID와 수신자 ID에서 만든 고정 delivery_id를 전송기에 제공한다.

## 메신저 추가 위치

1. `services/notifications/channels/base.py`의 인터페이스를 구현한다.
2. 새 전송기에서 인증·수신자 ID 검증, 공통 내용의 메신저 서식 변환, API 호출·오류 해석을 담당한다.
3. `services/notifications/registry.py`에 등록한다. 공통 워커와 P1 판정은 수정하지 않는다.
4. 프런트엔드 연결 폼을 추가하고 `notification-channels.ts`에 등록한다.
5. 수신자 JSON과 채널 설정을 저장해 사용한다. 지원되는 DM 방식과 추가 주소 필드는 메신저별로 검토한다.

## 기존 설치 업그레이드

이전 SQL 파일은 변경하지 않는다. `202612132200_notification_channels.sql`이 기존 설정과 암호문,
담당자·발송 이력, `slack_p1` 대기 작업을 새 이름으로 옮긴다. 성공한 발송과 기존 delivery_id는 유지한다.
업그레이드는 새 이미지를 먼저 빌드하고 기존 backend·analysis-worker·code-worker를 중지한 다음
migrate를 실행하고 새 앱들을 시작한다. 이전 앱이 이름이 바뀐 테이블을 읽으며 실행되지 않게 한다.
기존 Slack 설정 API는 호환용으로 유지한다.
