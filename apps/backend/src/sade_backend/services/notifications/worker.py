"""Process P1 deliveries through registered messenger adapters. Never calls an LLM."""

import logging
import os
import threading
from uuid import UUID, uuid5

import psycopg
from psycopg.rows import dict_row

from sade_common import db, jobs
from sade_common.secrets import SecretKeyError
from sade_backend import api_ref
from sade_backend.models import ApiDetail
from sade_backend.services import results
from . import content, recipients, settings
from .channels.base import DeliveryError
from .registry import CHANNELS

log = logging.getLogger(__name__)


def prepare(conn, job):
    payload = job['payload']
    channel = payload['channel']
    if channel not in CHANNELS:
        return None, 'unsupported_channel'
    with conn.cursor(row_factory=dict_row) as cur:
        config = cur.execute('SELECT * FROM ops.notification_settings WHERE singleton').fetchone()
        connection = cur.execute('SELECT * FROM ops.notification_channels WHERE channel=%s', (channel,)).fetchone()
        if not config['enabled'] or config['generation'] != payload['generation']:
            return None, 'notifications_disabled'
        if not connection or not connection['enabled'] or connection['generation'] != payload['channel_generation']:
            return None, 'channel_disabled'
        latest = cur.execute("""SELECT 1 FROM result.inventory i JOIN result.run r ON r.run_id=i.run_id
            WHERE r.is_latest AND r.status='done' AND i.api_key=%s AND i.priority_grade='P1'""",
            (payload['api_key'],)).fetchone()
        if latest is None:
            return None, 'no_longer_p1'
        raw = results.get_api(cur, payload['run_id'], payload['api_key'])
        if raw is None:
            return None, 'analysis_removed'
        owner = cur.execute('SELECT owners FROM ops.api_owners WHERE api_key=%s', (payload['api_key'],)).fetchone()
    api = ApiDetail.model_validate({**raw, 'api_ref': api_ref.encode(payload['api_key'])})
    if (raw.get('sade.row_kind', 'api') != 'api' or api.external_target
            or api.gateway_probe or api.observation_reason is not None):
        return None, 'not_an_application_api'
    people = recipients.resolve(owner['owners'] if owner else [], config['members'] or {}, channel)
    if not people:
        return None, 'no_mapped_recipients'
    return (config, connection, api, people), None


def create_sender(channel, credentials):
    return CHANNELS[channel].create_sender(credentials)


def process_one(conn, *, sender_factory=create_sender, stop=None):
    job = jobs.claim(conn, ['notification_p1'], 'notifications')
    if job is None:
        return None
    job_id, lease = str(job['id']), str(job['lease_token'])
    sender = None
    try:
        prepared, reason = prepare(conn, job)
        if reason:
            jobs.finish(conn, job_id, lease, status='done', error=reason)
            log.info('Notification skipped: %s', reason)
            return 'skipped'
        config, connection, api, people = prepared
        channel = job['payload']['channel']
        sender = sender_factory(channel, settings.credentials(channel, connection['credentials_ciphertext']))
        for recipient in people:
            if stop is not None and stop.is_set():
                raise DeliveryError('worker_stopping', retryable=True)
            if not jobs.heartbeat(conn, job_id, lease):
                raise jobs.LostLease(job_id)
            current, reason = prepare(conn, job)
            if reason:
                jobs.finish(conn, job_id, lease, status='done', error=reason)
                return 'skipped'
            if current[0]['version'] != config['version'] or current[1]['version'] != connection['version'] or current[3] != people:
                raise DeliveryError('settings_changed', retryable=True, delay=1)
            delivery = conn.execute("""SELECT conversation_id, sent_at FROM ops.notification_deliveries
                WHERE job_id=%s AND channel=%s AND recipient_id=%s""", (job_id, channel, recipient.user_id)).fetchone()
            if delivery and delivery[1] is not None:
                continue
            message = content.build(api, job['payload']['run_id'], recipient.handles, config['dashboard_url'])
            result = sender.send(recipient, message,
                                 delivery_id=str(uuid5(UUID(job_id), recipient.user_id)),
                                 conversation_id=delivery[0] if delivery else None)
            conn.execute("""INSERT INTO ops.notification_deliveries
                (job_id,channel,recipient_id,conversation_id,external_message_id,sent_at) VALUES (%s,%s,%s,%s,%s,now())
                ON CONFLICT (job_id,channel,recipient_id) DO UPDATE SET conversation_id=EXCLUDED.conversation_id,
                external_message_id=EXCLUDED.external_message_id,sent_at=EXCLUDED.sent_at""",
                (job_id, channel, recipient.user_id, result.conversation_id, result.external_message_id))
        if not jobs.finish(conn, job_id, lease, status='done'):
            raise jobs.LostLease(job_id)
        return 'sent'
    except jobs.LostLease:
        return 'lost_lease'
    except DeliveryError as error:
        jobs.retry_or_fail(conn, job_id, lease, str(error), retryable=error.retryable, delay_seconds=error.delay)
        if error.delay:
            conn.execute("""UPDATE ops.jobs SET run_after=GREATEST(run_after,now()+(%s * interval '1 second'))
                WHERE id=%s AND status='queued'""", (error.delay, job_id))
        log.warning('Notification failed: %s', error)
        return 'error'
    except SecretKeyError:
        jobs.retry_or_fail(conn, job_id, lease, 'notification_secret_key_error', retryable=False)
        return 'error'
    except Exception as error:
        jobs.retry_or_fail(conn, job_id, lease, 'notification_error', retryable=isinstance(error, psycopg.Error))
        log.warning('Notification failed (%s)', type(error).__name__)
        return 'error'
    finally:
        if sender is not None:
            sender.close()


def run_forever(stop):
    while not stop.is_set():
        try:
            with db.connect(autocommit=True) as conn:
                while not stop.wait(1):
                    process_one(conn, stop=stop)
        except Exception as error:
            log.warning('Notification worker unavailable (%s)', type(error).__name__)
            stop.wait(5)


def start():
    if os.environ.get('SADE_NOTIFICATION_WORKER', os.environ.get('SADE_SLACK_WORKER', '1')) == '0':
        return None
    stop = threading.Event()
    thread = threading.Thread(target=run_forever, args=(stop,), name='notifications', daemon=True)
    thread.start()
    return stop, thread
