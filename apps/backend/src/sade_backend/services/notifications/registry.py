"""Register a channel here when its adapter and configuration form are implemented."""

from .channels.base import NotificationChannel
from .channels.slack import SlackChannel

CHANNELS: dict[str, NotificationChannel] = {"slack": SlackChannel()}
