import sqlite3
from datetime import datetime, timezone

from config import DB_PATH


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def init_sensor_registry():
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sensors (
                sensor_id TEXT PRIMARY KEY,
                hostname TEXT DEFAULT '',
                interface TEXT DEFAULT '',
                status TEXT DEFAULT 'UNKNOWN',
                packet_count INTEGER DEFAULT 0,
                last_seen TEXT NOT NULL,
                metadata_json TEXT DEFAULT '{}'
            )
            """
        )


def register_sensor(sensor_id, hostname="", interface="", metadata_json="{}"):
    init_sensor_registry()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO sensors(sensor_id, hostname, interface, status, packet_count, last_seen, metadata_json)
            VALUES (?, ?, ?, 'ONLINE', 0, ?, ?)
            ON CONFLICT(sensor_id) DO UPDATE SET
                hostname = excluded.hostname,
                interface = excluded.interface,
                status = 'ONLINE',
                last_seen = excluded.last_seen,
                metadata_json = excluded.metadata_json
            """,
            (sensor_id, hostname, interface, now_utc(), metadata_json)
        )


def heartbeat(sensor_id, packet_count=0, status="ONLINE", interface=""):
    init_sensor_registry()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO sensors(sensor_id, status, packet_count, interface, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(sensor_id) DO UPDATE SET
                status = excluded.status,
                packet_count = excluded.packet_count,
                interface = COALESCE(NULLIF(excluded.interface, ''), sensors.interface),
                last_seen = excluded.last_seen
            """,
            (sensor_id, status, int(packet_count or 0), interface, now_utc())
        )


def list_sensors():
    init_sensor_registry()
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM sensors ORDER BY last_seen DESC"
        ).fetchall()

    return [dict(row) for row in rows]
