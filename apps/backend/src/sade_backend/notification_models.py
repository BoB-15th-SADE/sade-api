"""Notification preferences and versioned GitHub-to-messenger membership documents."""

import json
import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, ValidationError, field_validator, model_validator

from sade_backend.services.notifications.registry import CHANNELS


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NotificationDestination(StrictModel):
    user_id: str = Field(min_length=1, max_length=300)
    enabled: StrictBool = True


class NotificationMember(StrictModel):
    enabled: StrictBool = True
    destinations: dict[str, NotificationDestination] = Field(min_length=1, max_length=32)


class NotificationMembers(StrictModel):
    schema_version: Literal[2] = 2
    users: dict[str, NotificationMember] = Field(min_length=1, max_length=1000)
    teams: dict[str, list[str]] = Field(default_factory=dict, max_length=1000)

    @model_validator(mode="after")
    def validate_members(self):
        users = {}
        for handle, member in self.users.items():
            name = handle.removeprefix("@").lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}", name) or name in users:
                raise ValueError("GitHub 개인 ID 형식이나 중복을 확인해 주세요.")
            for channel, destination in member.destinations.items():
                adapter = CHANNELS.get(channel)
                if adapter is None:
                    raise ValueError("지원하지 않는 알림 메신저입니다.")
                adapter.validate_recipient(destination.user_id)
            users[name] = member
        teams, references = {}, 0
        for handle, members in self.teams.items():
            name = handle.removeprefix("@").lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9_.-]{0,99}", name) or name in teams:
                raise ValueError("GitHub 팀 이름은 조직/팀 형식으로 중복 없이 입력해 주세요.")
            references += len(members)
            names = [member.removeprefix("@").lower() for member in members]
            if not names or references > 10000 or any(member not in users for member in names):
                raise ValueError("팀 구성원은 users에 등록하고 전체 구성원 항목은 10,000개 이하로 작성해 주세요.")
            teams[name] = list(dict.fromkeys(names))
        self.users, self.teams = users, teams
        return self


def parse_members(text: str) -> NotificationMembers:
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON에 중복된 항목 이름이 있습니다.")
            result[key] = value
        return result

    if len(text.encode("utf-8")) > 262144:
        raise ValueError("담당자 JSON 파일은 256 KB 이하로 선택해 주세요.")
    try:
        value = json.loads(text.removeprefix("\ufeff"), object_pairs_hook=unique_keys)
        # The previous Slack document remains accepted at the input boundary only.
        if isinstance(value, dict) and "schema_version" not in value and isinstance(value.get("users"), dict):
            value = dict(value)
            users = {}
            for handle, member in value["users"].items():
                if not isinstance(member, dict) or set(member) - {"slack_user_id", "enabled"} or "slack_user_id" not in member:
                    raise ValueError("이전 Slack 담당자 JSON 형식을 확인해 주세요.")
                users[handle] = {"enabled": member.get("enabled", True), "destinations": {
                    "slack": {"user_id": member["slack_user_id"]}}}
            value.update(schema_version=2, users=users)
        return NotificationMembers.model_validate(value)
    except json.JSONDecodeError as error:
        raise ValueError(f"JSON 형식을 확인해 주세요. {error.lineno}행 {error.colno}열") from None
    except ValidationError:
        raise ValueError("담당자 JSON의 schema_version, users, destinations, user_id, enabled, teams 형식을 확인해 주세요.") from None
    except RecursionError:
        raise ValueError("담당자 JSON 구조가 너무 깊습니다.") from None


def dashboard_url(value):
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


class NotificationChannelInput(StrictModel):
    enabled: StrictBool
    credentials: dict[str, SecretStr] | None = Field(default=None, max_length=20)


class NotificationSettingsInput(StrictModel):
    base_version: int = Field(ge=0)
    enabled: StrictBool
    channels: dict[str, NotificationChannelInput] = Field(default_factory=dict, max_length=32)
    members_json: str | None = Field(default=None, max_length=262144)
    members_filename: str | None = Field(default=None, min_length=1, max_length=200)
    dashboard_url: str | None = Field(default=None, max_length=2000)

    @field_validator("dashboard_url")
    @classmethod
    def validate_url(cls, value):
        return dashboard_url(value)

    @model_validator(mode="after")
    def validate_file(self):
        if (self.members_json is None) != (self.members_filename is None):
            raise ValueError("담당자 JSON 파일 내용과 파일 이름을 함께 보내 주세요.")
        if self.members_filename and not self.members_filename.lower().endswith(".json"):
            raise ValueError("담당자 매핑은 JSON 파일로 선택해 주세요.")
        if any(channel not in CHANNELS for channel in self.channels):
            raise ValueError("지원하지 않는 알림 메신저입니다.")
        return self


class NotificationChannelView(StrictModel):
    label: str
    enabled: bool
    has_credentials: bool


class NotificationSettingsView(StrictModel):
    version: int
    enabled: bool
    channels: dict[str, NotificationChannelView]
    members_filename: str
    member_count: int
    enabled_member_count: int
    team_count: int
    updated_at: datetime | None
    dashboard_url: str
