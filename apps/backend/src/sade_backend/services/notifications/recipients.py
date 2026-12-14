"""Resolve GitHub owners to unique recipients for one delivery channel."""

from .models import Recipient


def resolve(owners, members, channel):
    found = {}
    for owner in owners:
        name = owner.removeprefix("@").lower()
        for handle in members.get("teams", {}).get(name, []) if "/" in name else [name]:
            member = members.get("users", {}).get(handle)
            if not member or not member.get("enabled", True):
                continue
            destination = member.get("destinations", {}).get(channel)
            if destination and destination.get("enabled", True):
                found.setdefault(destination["user_id"], []).append(handle)
    return [Recipient(channel, user_id, tuple(dict.fromkeys(handles))) for user_id, handles in found.items()]
