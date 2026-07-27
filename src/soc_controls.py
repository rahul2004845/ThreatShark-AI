import sqlite3

from config import DB_PATH


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_controls():
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ip_lists (
                ip TEXT PRIMARY KEY,
                list_type TEXT NOT NULL CHECK(list_type IN ('allow', 'block')),
                reason TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


def upsert_ip(ip, list_type, reason=""):
    init_controls()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO ip_lists(ip, list_type, reason)
            VALUES (?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                list_type = excluded.list_type,
                reason = excluded.reason
            """
            ,
            (ip, list_type, reason)
        )


def remove_ip(ip):
    init_controls()
    with connect() as conn:
        conn.execute(
            "DELETE FROM ip_lists WHERE ip = ?",
            (ip,)
        )


def get_ip_list(list_type=None):
    init_controls()
    query = "SELECT * FROM ip_lists"
    params = []

    if list_type:
        query += " WHERE list_type = ?"
        params.append(list_type)

    query += " ORDER BY created_at DESC"

    with connect() as conn:
        rows = conn.execute(query, params).fetchall()

    return [
        dict(row)
        for row in rows
    ]


def get_ip_status(ip):
    init_controls()
    with connect() as conn:
        row = conn.execute(
            "SELECT list_type FROM ip_lists WHERE ip = ?",
            (ip,)
        ).fetchone()

    return row["list_type"] if row else None
