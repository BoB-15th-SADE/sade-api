# 이전 Slack 설정 API 호환

알림은 메신저 공통 구조로 이전했다. 새 설정 API와 JSON, 전송기 추가 방법은
[알림 연동](notification-settings.md)을 참고한다.

기존 `GET /api/v1/slack/settings`, `PUT /api/v1/slack/settings`는 호환용으로 유지하며 OpenAPI에서 deprecated로 표시한다.
기존 `bot_token`, `members_json`, `members_filename`, `enabled`, `dashboard_url`, `base_version` 입력을 받아
공통 알림 설정과 Slack 연결 설정에 반영한다. Token은 반환하지 않는다.
Slack을 끌 때 활성화된 다른 메신저 설정은 끄지 않는다.

기존 `slack_user_id` JSON은 입력 시 schema_version 2의 `destinations.slack.user_id`로 변환한다.
기존 암호화 토큰과 성공한 DM 이력, 대기 작업은 새 마이그레이션이 보존한다.
