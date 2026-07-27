import json
import sqlite3
from datetime import datetime, timezone

from config import DB_PATH


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_enterprise_tables():
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                analyst TEXT DEFAULT 'system',
                source_ip TEXT DEFAULT '',
                destination_ip TEXT DEFAULT '',
                action TEXT NOT NULL,
                rule_triggered TEXT DEFAULT '',
                reason TEXT DEFAULT '',
                result TEXT DEFAULT '',
                error TEXT DEFAULT ''
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS playbook_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                playbook_name TEXT NOT NULL,
                alert_id INTEGER DEFAULT 0,
                source_ip TEXT DEFAULT '',
                threat TEXT DEFAULT '',
                status TEXT DEFAULT '',
                actions_json TEXT DEFAULT '[]'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS prediction_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                engine TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                severity TEXT DEFAULT '',
                source_ip TEXT DEFAULT '',
                destination_ip TEXT DEFAULT ''
            )
            """
        )


def record_firewall_audit(
    action,
    source_ip,
    reason,
    result,
    analyst="system",
    destination_ip="",
    rule_triggered="",
    error=""
):
    init_enterprise_tables()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO firewall_audit (
                timestamp, analyst, source_ip, destination_ip, action,
                rule_triggered, reason, result, error
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_utc(),
                analyst,
                source_ip,
                destination_ip,
                action,
                rule_triggered,
                reason,
                result,
                error,
            )
        )


def list_firewall_audit(limit=100):
    init_enterprise_tables()
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM firewall_audit
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),)
        ).fetchall()

    return [dict(row) for row in rows]


def record_playbook_run(
    playbook_name,
    alert_id,
    source_ip,
    threat,
    status,
    actions
):
    init_enterprise_tables()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO playbook_runs (
                timestamp, playbook_name, alert_id, source_ip,
                threat, status, actions_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_utc(),
                playbook_name,
                int(alert_id or 0),
                source_ip,
                threat,
                status,
                json.dumps(actions),
            )
        )


def list_playbook_runs(limit=100):
    init_enterprise_tables()
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM playbook_runs
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),)
        ).fetchall()

    output = []
    for row in rows:
        item = dict(row)
        try:
            item["actions"] = json.loads(item.pop("actions_json", "[]"))
        except json.JSONDecodeError:
            item["actions"] = []
        output.append(item)

    return output


def record_prediction(
    engine,
    prediction,
    confidence,
    severity="",
    source_ip="",
    destination_ip=""
):
    init_enterprise_tables()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO prediction_metrics (
                timestamp, engine, prediction, confidence, severity,
                source_ip, destination_ip
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_utc(),
                engine,
                prediction,
                float(confidence or 0),
                severity,
                source_ip,
                destination_ip,
            )
        )


def prediction_summary():
    init_enterprise_tables()
    with connect() as conn:
        total = conn.execute(
            "SELECT COUNT(*) count FROM prediction_metrics"
        ).fetchone()["count"]
        threat_total = conn.execute(
            """
            SELECT COUNT(*) count FROM prediction_metrics
            WHERE prediction NOT IN ('Benign', 'BENIGN', 'Normal', 'Normal Traffic')
            """
        ).fetchone()["count"]
        rows = conn.execute(
            """
            SELECT prediction, COUNT(*) count, AVG(confidence) avg_confidence
            FROM prediction_metrics
            GROUP BY prediction
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

    return {
        "total_predictions": total,
        "threat_predictions": threat_total,
        "normal_predictions": max(total - threat_total, 0),
        "prediction_breakdown": [dict(row) for row in rows],
    }
