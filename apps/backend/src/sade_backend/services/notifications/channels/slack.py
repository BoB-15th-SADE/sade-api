"""Slack-specific formatting and transport. No priority or owner policy lives here."""

import re

from ..content import short
from ..models import DeliveryResult
from .slack_client import SlackClient


def render(content):
    # Explicit text styles keep API paths and GitHub names literal, without interpreting mentions or markup.
    parts, elements = [], []

    def add(value, **style):
        parts.append(value)
        element = {"type": "text", "text": value}
        if style:
            element["style"] = style
        elements.append(element)

    def separate():
        add("\n\n\n")

    add(content.title, bold=True)
    separate()
    add("대상:", bold=True)
    add(" ")
    add(f"{content.method} {content.path}", code=True)
    add("\n")
    add("담당자:", bold=True)
    add(" " + short(", ".join(content.owners)))
    for heading, items in (("점검 근거", content.reasons), ("조치 안내", content.actions)):
        separate()
        add(heading, bold=True)
        for item in items:
            add("\n- " + short(item))
    if content.detail_url:
        separate()
        add("상세 보기:", bold=True)
        add(" ")
        parts.append(content.detail_url)
        elements.append({"type": "link", "text": "API 상세 화면 열기", "url": content.detail_url})
    return {"text": "".join(parts), "blocks": [{"type": "rich_text", "elements": [
        {"type": "rich_text_section", "elements": elements}]}]}


class SlackSender:
    def __init__(self, token, *, client_factory=SlackClient):
        self.client = client_factory(token)

    def send(self, recipient, content, *, delivery_id, conversation_id=None):
        channel = conversation_id or self.client.open_dm(recipient.user_id)
        ts = self.client.send(channel, render(content), delivery_id)
        return DeliveryResult(channel, ts)

    def close(self):
        self.client.close()


class SlackChannel:
    name = "slack"
    label = "Slack"

    def validate_recipient(self, user_id):
        if not re.fullmatch(r"[UW][A-Z0-9]{8,31}", user_id):
            raise ValueError("Slack 사용자 ID 형식을 확인해 주세요.")

    def validate_credentials(self, credentials):
        if set(credentials) != {"bot_token"} or not re.fullmatch(r"xoxb-[A-Za-z0-9-]{1,507}", credentials["bot_token"]):
            raise ValueError("xoxb-로 시작하는 Slack Bot Token을 입력해 주세요.")

    def decode_legacy_credentials(self, value):
        credentials = {"bot_token": value}
        self.validate_credentials(credentials)
        return credentials

    def create_sender(self, credentials):
        return SlackSender(credentials["bot_token"])
