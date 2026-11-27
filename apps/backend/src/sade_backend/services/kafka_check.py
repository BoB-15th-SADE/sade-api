"""Checks before Vector connects to Kafka: does the address speak Kafka, which topics exist, how many messages
they keep and how many fall in the period. Read only: nothing is produced and no consumer offset is committed."""
import datetime as dt
import logging

from confluent_kafka import ConsumerGroupTopicPartitions, Consumer, KafkaException, TopicPartition
from confluent_kafka.admin import AdminClient, OffsetSpec

from sade_backend.services import kafka_security, stream_source

TIMEOUT = 5.0
MAX_TOPICS = 200  # topics listed for picking
MAX_COUNTED = 50  # topics whose message counts are looked up


def _client_conf(conf: dict, secrets: dict | None = None) -> dict:
    """conf: a validated connection (stream_source.validate). secrets: the values to try (a check before saving);
    None reads the saved ones. The same TLS and SASL settings vector gets, so a passed check means vector can read."""
    if secrets is None:
        secrets = kafka_security.stored(conf)
    return {"bootstrap.servers": ",".join(conf["bootstrap_servers"]), **kafka_security.librdkafka(conf, secrets),
            "socket.timeout.ms": int(TIMEOUT * 1000), "logger": _QUIET}


# librdkafka logs every failed connection attempt; the check reports the result instead.
_QUIET = logging.getLogger("sade.kafka_check")
_QUIET.addHandler(logging.NullHandler())
_QUIET.propagate = False


# Containers resolve names with Docker's DNS, not the server's /etc/hosts: a broker name kept only there is not found.
NAME_HINT = ("A broker name could not be resolved from the SADE server. Add it to SADE_EXTRA_HOSTS in .env "
             "(name=IP, then restart) or check the DNS server.")


def _name_not_found(results: list[dict]) -> bool:
    return any(not r["ok"] and r.get("error") == "Host name not found" for r in results)


def _explain(exc: Exception) -> str:
    """librdkafka's error as a hint. Its texts never hold the password or key values."""
    text = str(exc)
    lower = text.lower()
    if "authentication" in lower or ("sasl" in lower and ("fail" in lower or "invalid" in lower)):
        return ("SASL authentication failed. Check the mechanism, user name and password with the Kafka team.")
    if "certificate" in lower or "handshake" in lower or "ssl" in lower:
        return ("The TLS handshake failed. Check the security protocol, the CA certificate (and the client "
                "certificate if the brokers require one), or turn off the host name check if the brokers' "
                "certificates do not carry their addresses.")
    if "security.protocol" in text or "ApiVersion" in text:
        return ("The broker closed the connection. It may need another security protocol (TLS or SASL): "
                "choose the one the Kafka team uses.")
    if "resolve" in lower:
        return NAME_HINT
    if "Timed out" in text or "timed out" in text or "_TRANSPORT" in text or "Broker transport failure" in text:
        return ("No Kafka answer within 5 s. The address answers, but it is not a Kafka broker, "
                "or it needs another security protocol (TLS or SASL).")
    return text[:300]


def _iso(ms: int | None) -> str | None:
    return None if ms is None or ms < 0 else dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).isoformat()


def _offsets(admin: AdminClient, parts: list[TopicPartition], spec) -> dict:
    if not parts:
        return {}
    futures = admin.list_offsets({p: spec for p in parts}, request_timeout=TIMEOUT)
    return {(p.topic, p.partition): f.result().offset for p, f in futures.items()}


def _oldest_times(client: dict, group: str, parts: list[TopicPartition]) -> dict:
    """Kafka time of the first kept message of each partition (assign, never subscribe or commit)."""
    if not parts:
        return {}
    consumer = Consumer({**client, "group.id": f"{group}-check", "enable.auto.commit": False,
                         "enable.auto.offset.store": False, "enable.partition.eof": False})
    found: dict = {}
    try:
        consumer.assign(parts)
        deadline = dt.datetime.now() + dt.timedelta(seconds=TIMEOUT)
        while len(found) < len(parts) and dt.datetime.now() < deadline:
            msg = consumer.poll(0.5)
            if msg is None or msg.error():
                continue
            key = (msg.topic(), msg.partition())
            if key not in found:
                found[key] = msg.timestamp()[1]
    finally:
        consumer.close()
    return found


DAY_MS = 86_400_000


def check(conf: dict, retention_days: int = 30, secrets: dict | None = None) -> dict:
    """conf: stream_source.validate(..., need_topics=False). `ok` is False when connecting cannot work;
    `warnings` are things to look at that do not stop the connection. retention_days: SADE_LOG_RETENTION_DAYS,
    ClickHouse deletes rows whose log time is older as soon as they are stored. secrets: see _client_conf."""
    out = {"ok": False, "brokers": stream_source.reach(conf["bootstrap_servers"]), "kafka": None,
           "available_topics": [], "topics": [], "problems": [], "warnings": []}
    if not any(b["ok"] for b in out["brokers"]):
        out["problems"].append("No broker address answers.")
        if _name_not_found(out["brokers"]):
            out["problems"].append(NAME_HINT)
        return out
    client = _client_conf(conf, secrets)
    admin = AdminClient(client)
    try:
        meta = admin.list_topics(timeout=TIMEOUT)
    except KafkaException as exc:
        out["kafka"] = {"ok": False, "error": _explain(exc)}
        out["problems"].append(out["kafka"]["error"])
        return out
    out["kafka"] = {"ok": True, "brokers": len(meta.brokers), "cluster_id": meta.cluster_id}
    # After the first answer, clients (vector too) talk to the brokers at the addresses Kafka hands back
    # (advertised.listeners), not at the address typed in. Check those from here as well.
    advertised = stream_source.reach([f"{b.host}:{b.port}" for b in meta.brokers.values()])
    out["kafka"]["advertised"] = advertised
    unreachable = [b["server"] for b in advertised if not b["ok"]]
    if unreachable and len(unreachable) == len(advertised):
        out["problems"].append("Kafka answered, but none of the broker addresses it hands back can be reached from the "
                               "SADE server: " + ", ".join(unreachable) + ". Ask the Kafka team to check advertised.listeners.")
    elif unreachable:
        out["warnings"].append("Some broker addresses Kafka hands back cannot be reached from the SADE server: "
                               + ", ".join(unreachable) + ". Partitions led by them cannot be read (advertised.listeners).")
    if unreachable and _name_not_found(advertised):
        (out["problems"] if len(unreachable) == len(advertised) else out["warnings"]).append(NAME_HINT)

    topics = {name: t for name, t in meta.topics.items() if not name.startswith("__") and t.error is None}
    names = sorted(topics)
    out["available_topics"] = [{"name": n, "partitions": len(topics[n].partitions)} for n in names[:MAX_TOPICS]]
    if len(names) > MAX_TOPICS:
        out["warnings"].append(f"{len(names)} topics; only the first {MAX_TOPICS} are listed. Type other names.")

    chosen = conf.get("topics") or []
    missing = [t for t in chosen if t not in topics]
    if missing:
        out["problems"].append("Topic not found: " + ", ".join(missing))
    counted = [t for t in chosen if t in topics] + [t for t in names if t not in chosen]
    counted = counted[:MAX_COUNTED]
    parts = [TopicPartition(t, p) for t in counted for p in topics[t].partitions]
    start, end = stream_source.period_window(conf)
    try:
        low = _offsets(admin, parts, OffsetSpec.earliest())
        high = _offsets(admin, parts, OffsetSpec.latest())
        since = _offsets(admin, parts, OffsetSpec.for_timestamp(start)) if start is not None else {}
    except KafkaException as exc:
        out["warnings"].append("Message counts could not be read: " + _explain(exc))
        low = high = since = {}

    first = {}
    chosen_parts = [TopicPartition(t, p, low[(t, p)]) for t in chosen if t in topics for p in topics[t].partitions
                    if (t, p) in low and high.get((t, p), 0) > low[(t, p)]]
    try:
        first = _oldest_times(client, conf.get("group_id") or "sade", chosen_parts)
    except KafkaException:
        pass

    for t in counted:
        keys = [(t, p) for p in topics[t].partitions]
        row = {"name": t, "partitions": len(keys), "chosen": t in chosen}
        if all(k in low and k in high for k in keys):
            row["messages"] = sum(high[k] - low[k] for k in keys)
            if start is not None:
                # first offset whose Kafka time is >= the start; -1 when no such message yet
                row["from_start"] = sum(high[k] - since[k] for k in keys if since.get(k, -1) >= 0)
        times = [first[k] for k in keys if k in first]
        if times:
            row["oldest"] = _iso(min(times))
        out["topics"].append(row)

    late: dict[str, list[str]] = {}  # oldest kept time (KST) -> chosen topics
    for row in out["topics"]:
        if not row["chosen"]:
            continue
        if row.get("messages") == 0:
            out["warnings"].append(f"{row['name']}: no messages kept now. Only new messages will arrive.")
        if start is not None and row.get("messages") and row.get("from_start") == 0:
            out["warnings"].append(f"{row['name']}: no message has a Kafka time on or after the start date.")
        if start is not None and row.get("oldest") and dt.datetime.fromisoformat(row["oldest"]).timestamp() * 1000 > start:
            kst = dt.datetime.fromisoformat(row["oldest"]).astimezone(stream_source.KST).strftime("%Y-%m-%d %H:%M")
            late.setdefault(kst, []).append(row["name"])
    if late:
        # Kafka only knows when a message arrived, not the time written in the log, so this cannot say
        # whether the period's logs are there; it says what may be missing. One line for all chosen topics.
        when = "; ".join(f"{', '.join(names)} {kst}" for kst, names in sorted(late.items()))
        out["warnings"].append("Kafka has only messages that arrived after these times, "
                               f"so logs of the period sent to Kafka earlier cannot be read: {when} (KST).")
    now = dt.datetime.now(dt.timezone.utc).timestamp() * 1000
    cutoff = now - retention_days * DAY_MS
    if end is not None and end <= cutoff:
        out["problems"].append(f"The whole period is older than the log retention ({retention_days} days): "
                               "rows would be deleted as soon as they are stored. Choose a later period.")
    elif start is not None and start < cutoff:
        day = dt.datetime.fromtimestamp(cutoff / 1000, stream_source.KST).strftime("%Y-%m-%d")
        out["warnings"].append(f"Logs dated before {day} (KST) are deleted as soon as they are stored "
                               f"(log retention {retention_days} days).")
    if end is not None and end < now:
        out["warnings"].append("The period has ended: messages produced from now on are read but not stored.")
    out["ok"] = not out["problems"] and bool(chosen)
    return out


# ── offsets for the read history (ops.log_source_read) ──

def _by_topic(items) -> dict:
    out: dict = {}
    for topic, partition, offset in items:
        if offset is not None and offset >= 0:
            out.setdefault(topic, {})[str(partition)] = int(offset)
    return out


def committed(conf: dict, group: str) -> dict:
    """{topic: {partition: next offset}} the group committed; {} when it never committed."""
    admin = AdminClient(_client_conf(conf))
    future = admin.list_consumer_group_offsets([ConsumerGroupTopicPartitions(group)], request_timeout=TIMEOUT)[group]
    return _by_topic((p.topic, p.partition, p.offset) for p in future.result().topic_partitions)


def ends(conf: dict, topics: list[str]) -> dict:
    """{topic: {partition: offset of the next message}}: where a group starting from "latest" begins."""
    admin = AdminClient(_client_conf(conf))
    meta = admin.list_topics(timeout=TIMEOUT)
    parts = [TopicPartition(t, p) for t in topics if t in meta.topics for p in meta.topics[t].partitions]
    return _by_topic((t, p, off) for (t, p), off in _offsets(admin, parts, OffsetSpec.latest()).items())


def lag(conf: dict) -> int | None:
    """Messages the live group has not stored yet, over the partitions it has committed (vector commits only what
    ClickHouse stored). None before its first commit."""
    done = committed(conf, stream_source.live_group(conf))
    if not done:
        return None
    end = ends(conf, conf["topics"])
    return sum(max(0, offset - done[topic][partition])
               for topic, parts in end.items() for partition, offset in parts.items()
               if partition in done.get(topic, {}))
