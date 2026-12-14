from typing import Protocol

from ..models import DeliveryResult, NotificationContent, Recipient


class DeliveryError(Exception):
    """Sanitized provider error; retry delay is in seconds and must be respected."""

    def __init__(self, code, *, retryable=False, delay=None):
        super().__init__(code)
        self.retryable, self.delay = retryable, delay


class NotificationSender(Protocol):
    def send(self, recipient: Recipient, content: NotificationContent, *,
             delivery_id: str, conversation_id: str | None = None) -> DeliveryResult: ...

    def close(self) -> None: ...


class NotificationChannel(Protocol):
    name: str
    label: str

    def validate_recipient(self, user_id: str) -> None: ...

    def validate_credentials(self, credentials: dict[str, str]) -> None: ...

    def decode_legacy_credentials(self, value: str) -> dict[str, str]: ...

    def create_sender(self, credentials: dict[str, str]) -> NotificationSender: ...
