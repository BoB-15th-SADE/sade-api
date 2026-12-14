"""Compatibility request/response models for the deprecated Slack-only settings API."""

import re
from datetime import datetime
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, StrictBool, field_validator, model_validator
from sade_backend.notification_models import StrictModel


class SlackSettingsInput(StrictModel):
    base_version: int = Field(ge=0)
    bot_token: SecretStr | None = Field(default=None, max_length=512)
    members_json: str | None = Field(default=None, max_length=262144)
    members_filename: str | None = Field(default=None, min_length=1, max_length=200)
    enabled: StrictBool
    dashboard_url: str | None = Field(default=None, max_length=2000)

    @field_validator("dashboard_url")
    @classmethod
    def validate_dashboard_url(cls, value):
        if not value:
            return value
        try:
            url = urlsplit(value)
            if (url.scheme not in ("http", "https") or not url.hostname or url.username is not None
                    or url.password is not None or url.query or url.fragment or url.port == 0
                    or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value):
                raise ValueError
        except ValueError:
            raise ValueError("SADE 주소는 계정 정보, 쿼리, fragment가 없는 HTTP(S) 주소로 입력해 주세요.") from None
        return value.rstrip("/")

    @field_validator("bot_token")
    @classmethod
    def validate_token(cls, value):
        if value is None or not value.get_secret_value().strip():
            return None
        token = value.get_secret_value().strip()
        if not re.fullmatch(r"xoxb-[A-Za-z0-9-]+", token):
            raise ValueError("xoxb-로 시작하는 Slack Bot Token을 입력해 주세요.")
        return SecretStr(token)

    @model_validator(mode="after")
    def validate_file(self):
        if (self.members_json is None) != (self.members_filename is None):
            raise ValueError("담당자 JSON 파일 내용과 파일 이름을 함께 보내 주세요.")
        if self.members_filename and not self.members_filename.lower().endswith(".json"):
            raise ValueError("담당자 매핑은 JSON 파일로 선택해 주세요.")
        return self


class SlackSettingsView(StrictModel):
    version: int
    enabled: bool
    has_token: bool
    members_filename: str
    member_count: int
    enabled_member_count: int
    team_count: int
    updated_at: datetime | None
    dashboard_url: str
