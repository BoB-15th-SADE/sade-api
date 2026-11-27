"""Resolve a registered GitHub connection without exposing token material."""

import psycopg

from sade_common.secrets import decrypt, github_api_url


def get_credential(conn: psycopg.Connection, source_id: str) -> tuple[str, str]:
    row = conn.execute("""SELECT c.base_url, s.token_ciphertext FROM ops.connection c
        JOIN ops.secrets s ON s.connection_id=c.id
        WHERE c.id=%s AND c.provider='github'""", (source_id,)).fetchone()
    if row is None:
        raise ValueError("GitHub connection not found")
    return github_api_url(row[0]), decrypt(row[1])
