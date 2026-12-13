"""Semantic notification data. These models contain no messenger payloads or credentials."""

from dataclasses import dataclass


@dataclass(frozen=True)
class NotificationContent:
    title: str
    method: str
    path: str
    owners: tuple[str, ...]
    reasons: tuple[str, ...]
    actions: tuple[str, ...]
    detail_url: str | None


@dataclass(frozen=True)
class Recipient:
    channel: str
    user_id: str
    handles: tuple[str, ...]


@dataclass(frozen=True)
class DeliveryResult:
    conversation_id: str
    external_message_id: str
