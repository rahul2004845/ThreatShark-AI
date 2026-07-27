import csv
import io
import sqlite3
from datetime import datetime, timezone

from config import DATABASE_URL, DB_PATH


def postgres_available():
    if not DATABASE_URL:
        return False

    try:
        import postgres_store
        postgres_store.init_postgres()
        return True
    except Exception:
        return False


def storage_backend():
    return "postgresql" if postgres_available() else "sqlite"


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    if postgres_available():
        return

    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                threat TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                engine TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                destination_ip TEXT DEFAULT '',
                protocol TEXT DEFAULT '',
                source_port INTEGER DEFAULT 0,
                destination_port INTEGER DEFAULT 0,
                packet_count INTEGER DEFAULT 0,
                byte_count INTEGER DEFAULT 0,
                mitre_id TEXT DEFAULT '',
                mitre_name TEXT DEFAULT '',
                basis TEXT DEFAULT '',
                status TEXT DEFAULT 'NEW',
                analyst_note TEXT DEFAULT '',
                false_positive INTEGER DEFAULT 0
            )
            """
        )
        ensure_column(conn, "alerts", "incident_id", "TEXT DEFAULT ''")
        ensure_column(conn, "alerts", "intel_summary", "TEXT DEFAULT ''")
        ensure_column(conn, "alerts", "explainability", "TEXT DEFAULT ''")
        ensure_column(conn, "alerts", "source_domain", "TEXT DEFAULT ''")
        ensure_column(conn, "alerts", "destination_domain", "TEXT DEFAULT ''")
        ensure_column(conn, "alerts", "analyst_owner", "TEXT DEFAULT 'Unassigned'")
        ensure_column(conn, "alerts", "closed_reason", "TEXT DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS suppressions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT DEFAULT '',
                threat TEXT DEFAULT '',
                reason TEXT DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feature_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                threat TEXT NOT NULL,
                features_json TEXT NOT NULL
            )
            """
        )


def ensure_column(conn, table, column, definition):
    columns = [
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    ]

    if column not in columns:
        conn.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
            ON alerts(timestamp)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_severity
            ON alerts(severity)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_source_ip
            ON alerts(source_ip)
            """
        )


def _parse_confidence(value):
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value or "0").strip().replace("%", "")

    try:
        number = float(text)
    except ValueError:
        return 0.0

    return number / 100 if number > 1 else number


def save_alert(alert):
    if postgres_available():
        import postgres_store
        return postgres_store.save_alert(alert)

    init_db()

    timestamp = alert.get("timestamp") or datetime.now(
        timezone.utc
    ).isoformat()

    mitre = alert.get("mitre") or {}

    row = {
        "timestamp": timestamp,
        "threat": alert.get("threat", "Unknown"),
        "severity": alert.get("severity", "LOW"),
        "confidence": _parse_confidence(alert.get("confidence", 0)),
        "engine": alert.get("engine", "LIVE"),
        "source_ip": alert.get("source_ip") or alert.get("ip") or "Unknown",
        "source_domain": alert.get("source_domain", ""),
        "destination_ip": alert.get("destination_ip", ""),
        "destination_domain": alert.get("destination_domain", ""),
        "protocol": alert.get("protocol", ""),
        "source_port": int(alert.get("source_port", 0) or 0),
        "destination_port": int(alert.get("destination_port", 0) or 0),
        "packet_count": int(alert.get("packet_count", 0) or 0),
        "byte_count": int(alert.get("byte_count", 0) or 0),
        "mitre_id": mitre.get("id", alert.get("mitre_id", "")),
        "mitre_name": mitre.get("name", alert.get("mitre_name", "")),
        "basis": alert.get("basis", ""),
        "status": alert.get("status", "NEW"),
        "analyst_note": alert.get("analyst_note", ""),
        "false_positive": int(bool(alert.get("false_positive", False)))
        ,
        "incident_id": alert.get("incident_id", ""),
        "intel_summary": alert.get("intel_summary", ""),
        "explainability": alert.get("explainability", ""),
        "analyst_owner": alert.get("analyst_owner", "Unassigned"),
        "closed_reason": alert.get("closed_reason", "")
    }

    with connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, threat, severity, confidence, engine,
                source_ip, destination_ip, protocol, source_port,
                destination_port, packet_count, byte_count, mitre_id,
                mitre_name, basis, status, analyst_note, false_positive,
                incident_id, intel_summary, explainability,
                source_domain, destination_domain, analyst_owner,
                closed_reason
            )
            VALUES (
                :timestamp, :threat, :severity, :confidence, :engine,
                :source_ip, :destination_ip, :protocol, :source_port,
                :destination_port, :packet_count, :byte_count, :mitre_id,
                :mitre_name, :basis, :status, :analyst_note, :false_positive,
                :incident_id, :intel_summary, :explainability,
                :source_domain, :destination_domain, :analyst_owner,
                :closed_reason
            )
            """,
            row
        )
        row["id"] = cursor.lastrowid

    row["confidence"] = round(row["confidence"], 4)
    return row


def list_alerts(
    severity=None,
    status=None,
    threat=None,
    source_ip=None,
    limit=200,
    include_closed=True,
    closed_only=False
):
    if postgres_available():
        import postgres_store
        return postgres_store.list_alerts(
            severity=severity,
            status=status,
            threat=threat,
            source_ip=source_ip,
            limit=limit,
            include_closed=include_closed,
            closed_only=closed_only
        )

    init_db()

    query = "SELECT * FROM alerts WHERE 1 = 1"
    params = []

    if severity:
        query += " AND severity = ?"
        params.append(severity)

    if status:
        query += " AND status = ?"
        params.append(status)

    if threat:
        query += " AND threat = ?"
        params.append(threat)

    if source_ip:
        query += " AND source_ip = ?"
        params.append(source_ip)

    if closed_only:
        query += " AND (status IN ('RESOLVED', 'FALSE_POSITIVE') OR false_positive = 1)"
    elif not include_closed:
        query += " AND status NOT IN ('RESOLVED', 'FALSE_POSITIVE') AND COALESCE(false_positive, 0) = 0"

    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))

    with connect() as conn:
        rows = conn.execute(query, params).fetchall()

    return [
        dict(row)
        for row in rows
    ]


def update_alert(
    alert_id,
    status=None,
    analyst_note=None,
    false_positive=None,
    analyst_owner=None,
    closed_reason=None
):
    if postgres_available():
        import postgres_store
        return postgres_store.update_alert(
            alert_id,
            status=status,
            analyst_note=analyst_note,
            false_positive=false_positive,
            analyst_owner=analyst_owner,
            closed_reason=closed_reason
        )

    init_db()

    updates = []
    params = []

    if status:
        updates.append("status = ?")
        params.append(status)

    if analyst_note is not None:
        updates.append("analyst_note = ?")
        params.append(analyst_note)

    if analyst_owner is not None:
        updates.append("analyst_owner = ?")
        params.append(analyst_owner or "Unassigned")

    if closed_reason is not None:
        updates.append("closed_reason = ?")
        params.append(closed_reason)

    if false_positive is not None:
        updates.append("false_positive = ?")
        params.append(int(bool(false_positive)))

        if false_positive:
            if "status = ?" not in updates:
                updates.append("status = ?")
                params.append("FALSE_POSITIVE")

            alert = get_alert(alert_id)
            if alert:
                add_suppression(
                    alert.get("source_ip", ""),
                    alert.get("threat", ""),
                    "Analyst marked alert as false positive"
                )

    if not updates:
        return get_alert(alert_id)

    params.append(alert_id)

    with connect() as conn:
        conn.execute(
            f"UPDATE alerts SET {', '.join(updates)} WHERE id = ?",
            params
        )

    return get_alert(alert_id)


def add_suppression(source_ip, threat, reason=""):
    if postgres_available():
        import postgres_store
        return postgres_store.add_suppression(source_ip, threat, reason)

    init_db()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO suppressions(source_ip, threat, reason)
            VALUES (?, ?, ?)
            """,
            (source_ip, threat, reason)
        )


def is_suppressed(source_ip, threat):
    if postgres_available():
        import postgres_store
        return postgres_store.is_suppressed(source_ip, threat)

    init_db()
    with connect() as conn:
        row = conn.execute(
            """
            SELECT id FROM suppressions
            WHERE (source_ip = ? OR source_ip = '')
            AND (threat = ? OR threat = '')
            LIMIT 1
            """,
            (source_ip, threat)
        ).fetchone()

    return row is not None


def list_suppressions():
    if postgres_available():
        import postgres_store
        return postgres_store.list_suppressions()

    init_db()
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM suppressions ORDER BY id DESC"
        ).fetchall()

    return [dict(row) for row in rows]


def save_feature_sample(threat, features):
    if postgres_available():
        import postgres_store
        return postgres_store.save_feature_sample(threat, features)

    init_db()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO feature_samples(timestamp, threat, features_json)
            VALUES (?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                threat,
                __import__("json").dumps(features)
            )
        )


def list_feature_samples(limit=500):
    if postgres_available():
        import postgres_store
        return postgres_store.list_feature_samples(limit)

    init_db()
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM feature_samples
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),)
        ).fetchall()

    return [dict(row) for row in rows]


def get_alert(alert_id):
    if postgres_available():
        import postgres_store
        return postgres_store.get_alert(alert_id)

    init_db()
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

    return dict(row) if row else None


def get_summary():
    if postgres_available():
        import postgres_store
        return postgres_store.get_summary()

    init_db()

    with connect() as conn:
        severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*) count
            FROM alerts
            GROUP BY severity
            """
        ).fetchall()

        threat_rows = conn.execute(
            """
            SELECT threat, COUNT(*) count
            FROM alerts
            GROUP BY threat
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

        top_sources = conn.execute(
            """
            SELECT source_ip, COUNT(*) count
            FROM alerts
            GROUP BY source_ip
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

        top_ports = conn.execute(
            """
            SELECT destination_port, COUNT(*) count
            FROM alerts
            WHERE destination_port > 0
            GROUP BY destination_port
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

        mitre_rows = conn.execute(
            """
            SELECT mitre_id, mitre_name, COUNT(*) count
            FROM alerts
            WHERE mitre_id != ''
            GROUP BY mitre_id, mitre_name
            ORDER BY count DESC
            LIMIT 10
            """
        ).fetchall()

        total = conn.execute(
            "SELECT COUNT(*) count FROM alerts"
        ).fetchone()["count"]

    return {
        "total": total,
        "severity": {row["severity"]: row["count"] for row in severity_rows},
        "threats": [dict(row) for row in threat_rows],
        "top_sources": [dict(row) for row in top_sources],
        "top_ports": [dict(row) for row in top_ports],
        "mitre": [dict(row) for row in mitre_rows],
    }


def get_incidents(limit=50):
    if postgres_available():
        import postgres_store
        return postgres_store.get_incidents(limit)

    init_db()
    with connect() as conn:
        rows = conn.execute(
            """
            SELECT
                COALESCE(NULLIF(incident_id, ''), source_ip || '-' || threat) incident_id,
                source_ip,
                threat,
                MIN(timestamp) first_seen,
                MAX(timestamp) last_seen,
                MAX(severity) severity,
                COUNT(*) alert_count,
                GROUP_CONCAT(DISTINCT mitre_id) mitre_ids
            FROM alerts
            GROUP BY COALESCE(NULLIF(incident_id, ''), source_ip || '-' || threat),
                     source_ip,
                     threat
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            (int(limit),)
        ).fetchall()

    return [dict(row) for row in rows]


def export_alerts_csv():
    rows = list_alerts(limit=10000)
    output = io.StringIO()

    fields = [
        "id",
        "timestamp",
        "threat",
        "severity",
        "confidence",
        "engine",
        "source_ip",
        "source_domain",
        "destination_ip",
        "destination_domain",
        "protocol",
        "source_port",
        "destination_port",
        "packet_count",
        "byte_count",
        "mitre_id",
        "mitre_name",
        "basis",
        "status",
        "analyst_note",
        "false_positive"
        ,
        "incident_id",
        "intel_summary",
        "explainability",
        "analyst_owner",
        "closed_reason"
    ]

    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()

    for row in rows:
        writer.writerow(
            {
                field: row.get(field, "")
                for field in fields
            }
        )

    return output.getvalue()


def clear_demo_alerts():
    if postgres_available():
        import postgres_store
        return postgres_store.clear_demo_alerts()

    init_db()

    with connect() as conn:
        cursor = conn.execute(
            """
            DELETE FROM alerts
            WHERE engine IN ('SIMULATION', 'TEST', 'PCAP')
            """
        )

    return cursor.rowcount
