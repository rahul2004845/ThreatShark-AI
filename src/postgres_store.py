from config import DATABASE_URL


def enabled():
    return bool(DATABASE_URL)


def _connect():
    import psycopg2
    return psycopg2.connect(DATABASE_URL)


def _parse_confidence(value):
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value or "0").replace("%", "").strip()

    try:
        number = float(text)
    except ValueError:
        return 0.0

    return number / 100 if number > 1 else number


def _json(value):
    from psycopg2.extras import Json
    return Json(value or {})


def init_postgres():
    if not enabled():
        return False

    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id SERIAL PRIMARY KEY,
                    sqlite_id INTEGER,
                    timestamp TEXT,
                    threat TEXT,
                    severity TEXT,
                    confidence DOUBLE PRECISION,
                    engine TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    protocol TEXT,
                    source_port INTEGER,
                    destination_port INTEGER,
                    packet_count INTEGER,
                    byte_count INTEGER,
                    mitre_id TEXT,
                    mitre_name TEXT,
                    basis TEXT,
                    status TEXT,
                    analyst_owner TEXT,
                    false_positive INTEGER,
                    source_domain TEXT,
                    destination_domain TEXT,
                    geoip JSONB,
                    intel JSONB,
                    geo_country TEXT,
                    geo_city TEXT,
                    latitude DOUBLE PRECISION,
                    longitude DOUBLE PRECISION,
                    reputation TEXT,
                    reputation_score INTEGER
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS suppressions (
                    id SERIAL PRIMARY KEY,
                    source_ip TEXT DEFAULT '',
                    threat TEXT DEFAULT '',
                    reason TEXT DEFAULT '',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS feature_samples (
                    id SERIAL PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    threat TEXT NOT NULL,
                    features_json TEXT NOT NULL
                )
                """
            )
            for statement in [
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS analyst_note TEXT DEFAULT ''",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id TEXT DEFAULT ''",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS intel_summary TEXT DEFAULT ''",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS explainability TEXT DEFAULT ''",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS closed_reason TEXT DEFAULT ''",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS source_domain TEXT",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS destination_domain TEXT",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS geoip JSONB",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS intel JSONB",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS geo_country TEXT",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS geo_city TEXT",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS latitude DOUBLE PRECISION",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS longitude DOUBLE PRECISION",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS reputation TEXT",
                "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS reputation_score INTEGER",
                "CREATE INDEX IF NOT EXISTS idx_threatshark_alerts_timestamp ON alerts(timestamp)",
                "CREATE INDEX IF NOT EXISTS idx_threatshark_alerts_severity ON alerts(severity)",
                "CREATE INDEX IF NOT EXISTS idx_threatshark_alerts_source_ip ON alerts(source_ip)",
                "CREATE INDEX IF NOT EXISTS idx_threatshark_alerts_geo ON alerts(latitude, longitude)",
            ]:
                cursor.execute(statement)
    return True


def _row(alert):
    mitre = alert.get("mitre") or {}

    return {
        "timestamp": alert.get("timestamp"),
        "threat": alert.get("threat", "Unknown"),
        "severity": alert.get("severity", "LOW"),
        "confidence_value": _parse_confidence(alert.get("confidence")),
        "engine": alert.get("engine", "LIVE"),
        "source_ip": alert.get("source_ip") or alert.get("ip") or "Unknown",
        "destination_ip": alert.get("destination_ip", ""),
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
        "analyst_owner": alert.get("analyst_owner", "Unassigned"),
        "false_positive": int(bool(alert.get("false_positive", False))),
        "incident_id": alert.get("incident_id", ""),
        "intel_summary": alert.get("intel_summary", ""),
        "explainability": alert.get("explainability", ""),
        "closed_reason": alert.get("closed_reason", ""),
        "source_domain": alert.get("source_domain", ""),
        "destination_domain": alert.get("destination_domain", ""),
    }


def save_alert(alert):
    from datetime import datetime, timezone

    init_postgres()
    geoip = alert.get("geoip") or {}
    row = {
        **_row(alert),
        "timestamp": alert.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "sqlite_id": alert.get("id"),
        "geoip": _json(geoip),
        "intel": _json(alert.get("intel") or {}),
        "geo_country": geoip.get("country", "Unknown"),
        "geo_city": geoip.get("city", "Unknown"),
        "latitude": geoip.get("latitude"),
        "longitude": geoip.get("longitude"),
        "reputation": geoip.get("reputation", "Unknown"),
        "reputation_score": geoip.get("reputation_score", 0),
    }

    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO alerts (
                    sqlite_id, timestamp, threat, severity, confidence, engine,
                    source_ip, destination_ip, protocol, source_port,
                    destination_port, packet_count, byte_count, mitre_id,
                    mitre_name, basis, status, analyst_note, analyst_owner,
                    false_positive, incident_id, intel_summary, explainability,
                    closed_reason, source_domain, destination_domain, geoip,
                    intel, geo_country, geo_city, latitude, longitude,
                    reputation, reputation_score
                )
                VALUES (
                    %(sqlite_id)s, %(timestamp)s, %(threat)s, %(severity)s,
                    %(confidence_value)s, %(engine)s, %(source_ip)s,
                    %(destination_ip)s, %(protocol)s, %(source_port)s,
                    %(destination_port)s, %(packet_count)s, %(byte_count)s,
                    %(mitre_id)s, %(mitre_name)s, %(basis)s, %(status)s,
                    %(analyst_note)s, %(analyst_owner)s, %(false_positive)s,
                    %(incident_id)s, %(intel_summary)s, %(explainability)s,
                    %(closed_reason)s, %(source_domain)s,
                    %(destination_domain)s, %(geoip)s, %(intel)s,
                    %(geo_country)s, %(geo_city)s, %(latitude)s,
                    %(longitude)s, %(reputation)s, %(reputation_score)s
                )
                RETURNING *
                """,
                row
            )
            columns = [desc[0] for desc in cursor.description]
            saved = dict(zip(columns, cursor.fetchone()))

    saved["confidence"] = round(float(saved.get("confidence") or 0), 4)
    return saved


def list_alerts(
    severity=None,
    status=None,
    threat=None,
    source_ip=None,
    limit=200,
    include_closed=True,
    closed_only=False
):
    init_postgres()
    query = "SELECT * FROM alerts WHERE 1 = 1"
    params = []

    if severity:
        query += " AND severity = %s"
        params.append(severity)

    if status:
        query += " AND status = %s"
        params.append(status)

    if threat:
        query += " AND threat = %s"
        params.append(threat)

    if source_ip:
        query += " AND source_ip = %s"
        params.append(source_ip)

    if closed_only:
        query += " AND (status IN ('RESOLVED', 'FALSE_POSITIVE') OR COALESCE(false_positive, 0) = 1)"
    elif not include_closed:
        query += " AND status NOT IN ('RESOLVED', 'FALSE_POSITIVE') AND COALESCE(false_positive, 0) = 0"

    query += " ORDER BY id DESC LIMIT %s"
    params.append(int(limit))

    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query, params)
            columns = [desc[0] for desc in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]


def get_alert(alert_id):
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM alerts WHERE id = %s", (alert_id,))
            row = cursor.fetchone()
            if not row:
                return None
            columns = [desc[0] for desc in cursor.description]
            return dict(zip(columns, row))


def update_alert(
    alert_id,
    status=None,
    analyst_note=None,
    false_positive=None,
    analyst_owner=None,
    closed_reason=None
):
    init_postgres()
    updates = []
    params = []

    if status:
        updates.append("status = %s")
        params.append(status)

    if analyst_note is not None:
        updates.append("analyst_note = %s")
        params.append(analyst_note)

    if analyst_owner is not None:
        updates.append("analyst_owner = %s")
        params.append(analyst_owner or "Unassigned")

    if closed_reason is not None:
        updates.append("closed_reason = %s")
        params.append(closed_reason)

    if false_positive is not None:
        updates.append("false_positive = %s")
        params.append(int(bool(false_positive)))

        if false_positive and "status = %s" not in updates:
            updates.append("status = %s")
            params.append("FALSE_POSITIVE")

    if updates:
        params.append(alert_id)
        with _connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    f"UPDATE alerts SET {', '.join(updates)} WHERE id = %s",
                    params
                )

    if false_positive:
        alert = get_alert(alert_id)
        if alert:
            add_suppression(
                alert.get("source_ip", ""),
                alert.get("threat", ""),
                "Analyst marked alert as false positive"
            )

    return get_alert(alert_id)


def add_suppression(source_ip, threat, reason=""):
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO suppressions(source_ip, threat, reason)
                VALUES (%s, %s, %s)
                """,
                (source_ip, threat, reason)
            )


def is_suppressed(source_ip, threat):
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id FROM suppressions
                WHERE (source_ip = %s OR source_ip = '')
                AND (threat = %s OR threat = '')
                LIMIT 1
                """,
                (source_ip, threat)
            )
            return cursor.fetchone() is not None


def list_suppressions():
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM suppressions ORDER BY id DESC")
            columns = [desc[0] for desc in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]


def save_feature_sample(threat, features):
    import json
    from datetime import datetime, timezone

    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO feature_samples(timestamp, threat, features_json)
                VALUES (%s, %s, %s)
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    threat,
                    json.dumps(features)
                )
            )


def list_feature_samples(limit=500):
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT * FROM feature_samples
                ORDER BY id DESC
                LIMIT %s
                """,
                (int(limit),)
            )
            columns = [desc[0] for desc in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]


def get_summary():
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT severity, COUNT(*) count FROM alerts GROUP BY severity")
            severity_rows = cursor.fetchall()

            cursor.execute(
                """
                SELECT threat, COUNT(*) count
                FROM alerts
                GROUP BY threat
                ORDER BY count DESC
                LIMIT 10
                """
            )
            threat_rows = cursor.fetchall()

            cursor.execute(
                """
                SELECT source_ip, COUNT(*) count
                FROM alerts
                GROUP BY source_ip
                ORDER BY count DESC
                LIMIT 10
                """
            )
            top_sources = cursor.fetchall()

            cursor.execute(
                """
                SELECT destination_port, COUNT(*) count
                FROM alerts
                WHERE destination_port > 0
                GROUP BY destination_port
                ORDER BY count DESC
                LIMIT 10
                """
            )
            top_ports = cursor.fetchall()

            cursor.execute(
                """
                SELECT mitre_id, mitre_name, COUNT(*) count
                FROM alerts
                WHERE mitre_id != ''
                GROUP BY mitre_id, mitre_name
                ORDER BY count DESC
                LIMIT 10
                """
            )
            mitre_rows = cursor.fetchall()

            cursor.execute("SELECT COUNT(*) count FROM alerts")
            total = cursor.fetchone()[0]

    return {
        "total": total,
        "severity": {row[0]: row[1] for row in severity_rows},
        "threats": [{"threat": row[0], "count": row[1]} for row in threat_rows],
        "top_sources": [{"source_ip": row[0], "count": row[1]} for row in top_sources],
        "top_ports": [{"destination_port": row[0], "count": row[1]} for row in top_ports],
        "mitre": [
            {"mitre_id": row[0], "mitre_name": row[1], "count": row[2]}
            for row in mitre_rows
        ],
    }


def get_incidents(limit=50):
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT
                    COALESCE(NULLIF(incident_id, ''), source_ip || '-' || threat) incident_id,
                    source_ip,
                    threat,
                    MIN(timestamp) first_seen,
                    MAX(timestamp) last_seen,
                    MAX(severity) severity,
                    COUNT(*) alert_count,
                    STRING_AGG(DISTINCT mitre_id, ',') mitre_ids
                FROM alerts
                GROUP BY COALESCE(NULLIF(incident_id, ''), source_ip || '-' || threat),
                         source_ip,
                         threat
                ORDER BY last_seen DESC
                LIMIT %s
                """,
                (int(limit),)
            )
            columns = [desc[0] for desc in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]


def clear_demo_alerts():
    init_postgres()
    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM alerts
                WHERE engine IN ('SIMULATION', 'TEST', 'PCAP')
                """
            )
            return cursor.rowcount


def mirror_alert(alert):
    if not enabled():
        return {
            "enabled": False,
            "mirrored": False
        }

    init_postgres()
    geoip = alert.get("geoip") or {}

    with _connect() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO alerts (
                    sqlite_id, timestamp, threat, severity, confidence, engine,
                    source_ip, destination_ip, protocol, source_port,
                    destination_port, packet_count, byte_count, mitre_id,
                    mitre_name, basis, status, analyst_owner, false_positive,
                    source_domain, destination_domain, geoip, intel,
                    geo_country, geo_city, latitude, longitude,
                    reputation, reputation_score
                )
                VALUES (
                    %(sqlite_id)s, %(timestamp)s, %(threat)s, %(severity)s,
                    %(confidence_value)s, %(engine)s, %(source_ip)s,
                    %(destination_ip)s, %(protocol)s, %(source_port)s,
                    %(destination_port)s, %(packet_count)s, %(byte_count)s,
                    %(mitre_id)s, %(mitre_name)s, %(basis)s, %(status)s,
                    %(analyst_owner)s, %(false_positive)s,
                    %(source_domain)s, %(destination_domain)s, %(geoip)s,
                    %(intel)s, %(geo_country)s, %(geo_city)s,
                    %(latitude)s, %(longitude)s, %(reputation)s,
                    %(reputation_score)s
                )
                """,
                {
                    **alert,
                    "sqlite_id": alert.get("id"),
                    "confidence_value": _parse_confidence(alert.get("confidence")),
                    "false_positive": int(bool(alert.get("false_positive", False))),
                    "source_domain": alert.get("source_domain", ""),
                    "destination_domain": alert.get("destination_domain", ""),
                    "geoip": _json(geoip),
                    "intel": _json(alert.get("intel") or {}),
                    "geo_country": geoip.get("country", "Unknown"),
                    "geo_city": geoip.get("city", "Unknown"),
                    "latitude": geoip.get("latitude"),
                    "longitude": geoip.get("longitude"),
                    "reputation": geoip.get("reputation", "Unknown"),
                    "reputation_score": geoip.get("reputation_score", 0),
                    "analyst_owner": alert.get("analyst_owner", "Unassigned"),
                }
            )

    return {
        "enabled": True,
        "mirrored": True
    }


def health():
    if not enabled():
        return {
            "enabled": False,
            "status": "not_configured"
        }

    try:
        init_postgres()
        return {
            "enabled": True,
            "status": "online"
        }
    except Exception as exc:
        return {
            "enabled": True,
            "status": "error",
            "error": str(exc)
        }
