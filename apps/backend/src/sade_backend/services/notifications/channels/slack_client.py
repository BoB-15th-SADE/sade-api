"""Outbound-only Slack Web API client. Never log tokens or Slack response bodies."""

import httpx


from .base import DeliveryError


class SlackError(DeliveryError):
    pass


def retry_delay(response):
    try:
        return max(1, int(response.headers.get("Retry-After", "60")))
    except ValueError:
        return 60


class SlackClient:
    def __init__(self, token, *, transport=None):
        self.http = httpx.Client(headers={"Authorization": f"Bearer {token}"},
                                 timeout=10, follow_redirects=False, transport=transport)

    def close(self):
        self.http.close()

    def call(self, method, payload):
        try:
            response = self.http.post("https://slack.com/api/" + method, json=payload)
        except httpx.RequestError:
            raise SlackError("slack_network_error", retryable=True) from None
        if response.status_code == 429:
            raise SlackError("slack_rate_limited", retryable=True, delay=retry_delay(response))
        if response.status_code >= 500:
            raise SlackError("slack_unavailable", retryable=True)
        if response.status_code != 200:
            raise SlackError("slack_http_error")
        try:
            data = response.json()
        except ValueError:
            raise SlackError("slack_invalid_response", retryable=True) from None
        if not isinstance(data, dict):
            raise SlackError("slack_invalid_response", retryable=True)
        if data.get("ok") is not True:
            code = data.get("error")
            if code in ("ratelimited", "rate_limited"):
                raise SlackError("slack_rate_limited", retryable=True, delay=retry_delay(response))
            if code in ("invalid_auth", "not_authed", "token_revoked", "token_expired", "account_inactive",
                        "missing_scope", "user_not_found", "user_disabled", "cannot_dm_user", "not_allowed_token_type"):
                raise SlackError("slack_" + code)
            transient = code in ("internal_error", "fatal_error", "service_unavailable", "request_timeout")
            raise SlackError("slack_unavailable" if transient else "slack_api_error", retryable=transient)
        return data

    def open_dm(self, user_id):
        data = self.call("conversations.open", {"users": user_id})
        channel = data.get("channel")
        if not isinstance(channel, dict) or not isinstance(channel.get("id"), str) or not channel["id"].startswith("D"):
            raise SlackError("slack_invalid_response", retryable=True)
        return channel["id"]

    def send(self, channel, message, client_msg_id):
        data = self.call("chat.postMessage", {"channel": channel, **message, "client_msg_id": client_msg_id,
                                             "mrkdwn": False, "parse": "none", "unfurl_links": False, "unfurl_media": False})
        if not isinstance(data.get("ts"), str):
            raise SlackError("slack_invalid_response", retryable=True)
        return data["ts"]
