import json
import os
from datetime import datetime, timezone

import joblib
import pandas as pd
from flask import Flask, Response, jsonify, render_template, request, session
from flask_socketio import SocketIO

from alert_store import (
    clear_demo_alerts,
    export_alerts_csv,
    get_incidents,
    get_summary,
    init_db,
    is_suppressed,
    list_alerts,
    list_suppressions,
    save_alert,
    storage_backend,
    update_alert,
)
from app_logging import get_logger
from attack_lab import get_attack_lab
from auth import current_user, require_role, require_token
from auth_store import authenticate, init_auth_store, list_users
from capture_state import (
    load_capture_config,
    load_capture_status,
    save_capture_config,
    save_capture_status,
)
from config import (
    APP_DEBUG,
    APP_HOST,
    APP_PORT,
    AUTH_ENABLED,
    BASE_DIR,
    DATABASE_URL,
    DEMO_MODE_ENABLED,
    GEOIP_ASN_DB_PATH,
    GEOIP_DB_PATH,
    MODEL_PATH,
    SECRET_KEY,
    SENSOR_SHARED_TOKEN,
    TRUST_LOCAL_SENSOR,
)
from drift_monitor import get_drift_summary
from dns_resolver import reverse_dns
from domain_monitor import domain_summary, load_domain_events
from enterprise_store import (
    init_enterprise_tables,
    list_firewall_audit,
    list_playbook_runs,
    prediction_summary,
    record_prediction,
)
from explainability import explain_prediction, explain_to_text
from firewall_blocker import block_ip, unblock_ip
from geoip_enrichment import enrich_geoip
from live_stats import get_stats
from mitre_mapper import get_mitre, normalize_threat
from pcap_replay import replay_pcap
from postgres_store import health as postgres_health, mirror_alert
from production_readiness import get_production_readiness
from reporting import build_pdf_response
from sensor_registry import (
    heartbeat,
    init_sensor_registry,
    list_sensors,
    register_sensor,
)
from simulator import build_simulated_alert
from soar_engine import load_playbooks, run_playbooks
from soc_controls import get_ip_list, init_controls, remove_ip, upsert_ip
from threat_intel import enrich_ip


logger = get_logger("deploy")

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static"
)
app.secret_key = SECRET_KEY

socketio = SocketIO(
    app,
    cors_allowed_origins="*"
)

print("\nLoading ThreatShark AI Model...")

model = joblib.load(MODEL_PATH)

FEATURE_COLUMNS = list(
    model.feature_names_in_
)

print("Model Loaded Successfully")
print(f"Features Loaded: {len(FEATURE_COLUMNS)}")

init_db()
init_controls()
init_enterprise_tables()
init_auth_store()
init_sensor_registry()
demo_mode_active = DEMO_MODE_ENABLED


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def confidence_text(confidence):
    return f"{round(float(confidence) * 100, 2)}%"


def severity_from_confidence(confidence):
    if confidence >= 0.95:
        return "CRITICAL"

    if confidence >= 0.85:
        return "HIGH"

    if confidence >= 0.70:
        return "MEDIUM"

    return "LOW"


def hydrate_alert(alert):
    threat = normalize_threat(
        alert.get("threat", "Unknown")
    )

    alert["threat"] = threat
    alert["mitre"] = alert.get("mitre") or get_mitre(threat)
    alert["timestamp"] = alert.get("timestamp") or now_utc()
    alert["source_ip"] = alert.get("source_ip") or alert.get("ip") or "Unknown"
    alert["ip"] = alert["source_ip"]
    alert["destination_ip"] = alert.get("destination_ip", "")
    alert["source_domain"] = alert.get(
        "source_domain",
        reverse_dns(alert["source_ip"])
    )
    alert["destination_domain"] = alert.get(
        "destination_domain",
        reverse_dns(alert["destination_ip"])
    )
    alert["protocol"] = alert.get("protocol", "")
    alert["source_port"] = int(alert.get("source_port", 0) or 0)
    alert["destination_port"] = int(alert.get("destination_port", 0) or 0)
    alert["packet_count"] = int(alert.get("packet_count", 0) or 0)
    alert["byte_count"] = int(alert.get("byte_count", 0) or 0)
    alert["engine"] = alert.get("engine", "LIVE")
    alert["basis"] = alert.get("basis", "")
    alert["status"] = alert.get("status", "NEW")
    alert["confidence"] = alert.get("confidence", "0%")
    alert["incident_id"] = alert.get(
        "incident_id",
        f"{alert['source_ip']}::{threat}"
    )

    intel = enrich_ip(alert["source_ip"])
    alert["intel"] = intel
    alert["geoip"] = enrich_geoip(alert["source_ip"])
    alert["intel_summary"] = alert.get("intel_summary", intel["summary"])

    if "explainability" not in alert:
        alert["explainability"] = ""

    return alert


def store_and_emit(alert):
    hydrated = hydrate_alert(alert)

    if (
        hydrated.get("engine") not in {"SIMULATION", "TEST"}
        and is_suppressed(hydrated["source_ip"], hydrated["threat"])
    ):
        logger.info(
            f"suppressed alert threat={hydrated['threat']} "
            f"source={hydrated['source_ip']}"
        )
        return {
            **hydrated,
            "suppressed": True
        }

    saved = save_alert(hydrated)

    emitted = {
        **hydrated,
        **saved,
        "confidence": confidence_text(saved["confidence"]),
        "mitre": {
            "id": saved.get("mitre_id", ""),
            "name": saved.get("mitre_name", "")
        },
        "intel": hydrated.get("intel", {})
    }

    socketio.emit("new_alert", emitted)
    emitted["playbook_runs"] = run_playbooks(emitted)

    if storage_backend() == "postgresql":
        emitted["postgres"] = {
            "enabled": True,
            "primary": True,
            "mirrored": False
        }
    else:
        try:
            emitted["postgres"] = mirror_alert(emitted)
        except Exception as exc:
            emitted["postgres"] = {
                "enabled": bool(DATABASE_URL),
                "primary": False,
                "mirrored": False,
                "error": str(exc)
            }
            logger.warning(f"postgres alert mirror failed: {exc}")

    logger.info(
        f"alert id={saved['id']} threat={saved['threat']} "
        f"severity={saved['severity']} source={saved['source_ip']}"
    )

    return emitted


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    user = authenticate(
        data.get("username", ""),
        data.get("password", "")
    )

    if not user:
        return jsonify(
            {
                "status": "error",
                "message": "Invalid username or password"
            }
        ), 401

    session["user"] = user

    return jsonify(
        {
            "status": "success",
            "user": user
        }
    )


@app.route("/auth/logout", methods=["POST"])
def auth_logout():
    session.pop("user", None)

    return jsonify({"status": "success"})


@app.route("/auth/me")
def auth_me():
    user = current_user()

    return jsonify(
        {
            "auth_enabled": AUTH_ENABLED,
            "authenticated": bool(user),
            "user": user
        }
    )


@app.route("/auth/users")
@require_role("admin")
def auth_users():
    return jsonify(list_users())


@app.route("/health")
def health():
    return jsonify(
        {
            "status": "online",
            "model_loaded": True,
            "feature_count": len(FEATURE_COLUMNS),
            "database": storage_backend()
        }
    )


@app.route("/capture/interfaces")
def capture_interfaces():
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
    except Exception as exc:
        interfaces = []
        logger.error(f"Could not list capture interfaces: {exc}")

    return jsonify(
        {
            "interfaces": interfaces,
            "selected": load_capture_config().get("interface", "")
        }
    )


@app.route("/capture/interface", methods=["POST"])
@require_token
def capture_interface_set():
    data = request.get_json() or {}
    config = save_capture_config(data.get("interface", ""))

    return jsonify(
        {
            "status": "success",
            "config": config,
            "message": "Restart live_capture.py for interface changes to take effect."
        }
    )


@app.route("/capture/status", methods=["GET", "POST"])
def capture_status():
    if request.method == "POST":
        data = request.get_json() or {}
        return jsonify(save_capture_status(data))

    return jsonify(load_capture_status())


@app.route("/features")
def features():
    return jsonify(
        {
            "feature_count": len(FEATURE_COLUMNS),
            "features": FEATURE_COLUMNS
        }
    )


@app.route("/traffic-stats")
def traffic_stats():
    return jsonify(get_stats())


@app.route("/alerts")
def alerts():
    status_filter = request.args.get("status") or None
    include_closed = request.args.get("include_closed", "false").lower() == "true"
    closed_only = request.args.get("closed_only", "false").lower() == "true"

    if status_filter:
        include_closed = True

    rows = list_alerts(
        severity=request.args.get("severity") or None,
        status=status_filter,
        threat=request.args.get("threat") or None,
        source_ip=request.args.get("source_ip") or None,
        limit=request.args.get("limit", 200),
        include_closed=include_closed,
        closed_only=closed_only
    )

    for row in rows:
        row["mitre"] = {
            "id": row.get("mitre_id", ""),
            "name": row.get("mitre_name", "")
        }
        row["ip"] = row.get("source_ip")
        row["confidence"] = confidence_text(row.get("confidence", 0))
        row["intel"] = enrich_ip(row.get("source_ip", ""))
        row["source_domain"] = row.get("source_domain") or reverse_dns(
            row.get("source_ip", "")
        )
        row["destination_domain"] = row.get(
            "destination_domain"
        ) or reverse_dns(row.get("destination_ip", ""))

    return jsonify(rows)


@app.route("/alerts/<int:alert_id>", methods=["PATCH"])
def alert_update(alert_id):
    data = request.get_json() or {}
    status = data.get("status")

    if data.get("false_positive"):
        status = "FALSE_POSITIVE"

    updated = update_alert(
        alert_id,
        status=status,
        analyst_note=data.get("analyst_note"),
        false_positive=data.get("false_positive"),
        analyst_owner=data.get("analyst_owner"),
        closed_reason=data.get("closed_reason")
    )

    if not updated:
        return jsonify({"status": "error", "message": "Alert not found"}), 404

    socketio.emit("alert_updated", updated)

    return jsonify(
        {
            "status": "success",
            "alert": updated
        }
    )


@app.route("/summary")
def summary():
    return jsonify(get_summary())


@app.route("/domains")
def domains():
    include_noise = request.args.get("include_noise", "false").lower() == "true"
    return jsonify(
        {
            "events": load_domain_events(
                request.args.get("limit", 100),
                include_noise=include_noise
            ),
            "top_domains": domain_summary(10, include_noise=include_noise)
        }
    )


@app.route("/geoip/<ip>")
def geoip(ip):
    return jsonify(enrich_geoip(ip))


@app.route("/geoip/attack-map")
def geoip_attack_map():
    rows = list_alerts(limit=request.args.get("limit", 500))
    points = {}

    for row in rows:
        source_ip = row.get("source_ip") or row.get("ip") or "Unknown"
        if source_ip == "Unknown":
            continue

        geo = enrich_geoip(source_ip)
        latitude = geo.get("latitude")
        longitude = geo.get("longitude")

        if latitude is None or longitude is None:
            continue

        key = f"{source_ip}:{latitude}:{longitude}"
        if key not in points:
            points[key] = {
                "ip": source_ip,
                "latitude": latitude,
                "longitude": longitude,
                "country": geo.get("country", "Unknown"),
                "city": geo.get("city", "Unknown"),
                "asn": geo.get("asn", "Unknown"),
                "provider": geo.get("provider", "Unknown"),
                "reputation": geo.get("reputation", "Unknown"),
                "reputation_score": geo.get("reputation_score", 0),
                "risk_level": geo.get("risk_level", "MEDIUM"),
                "scope": geo.get("scope", "unknown"),
                "alert_count": 0,
                "critical_count": 0,
                "high_count": 0,
                "latest_threat": row.get("threat", "Unknown"),
                "latest_seen": row.get("timestamp", "")
            }

        points[key]["alert_count"] += 1

        if row.get("severity") == "CRITICAL":
            points[key]["critical_count"] += 1
        elif row.get("severity") == "HIGH":
            points[key]["high_count"] += 1

        if row.get("id", 0) >= 0:
            points[key]["latest_threat"] = row.get("threat", "Unknown")
            points[key]["latest_seen"] = row.get("timestamp", "")

    return jsonify(
        {
            "points": sorted(
                points.values(),
                key=lambda item: item["alert_count"],
                reverse=True
            ),
            "note": (
                "Private lab IPs are plotted using GEOIP_FALLBACK_LATITUDE "
                "and GEOIP_FALLBACK_LONGITUDE. Public IPs use MaxMind when "
                "GEOIP_DB_PATH/GEOIP_ASN_DB_PATH are configured."
            )
        }
    )


@app.route("/soar/playbooks")
def soar_playbooks():
    return jsonify(load_playbooks())


@app.route("/soar/runs")
def soar_runs():
    return jsonify(list_playbook_runs(request.args.get("limit", 100)))


@app.route("/attack-lab")
def attack_lab():
    return jsonify(get_attack_lab())


@app.route("/sensor-health")
def sensor_health():
    capture = load_capture_status()
    stats = get_stats()
    captured = int(capture.get("packet_count", 0) or 0)
    total_stats_packets = int(stats.get("total_packets", 0) or 0)
    health = {
        "status": "ONLINE" if capture.get("running") else "OFFLINE",
        "interface": capture.get("interface", "default"),
        "packets_captured": captured,
        "packets_processed": min(total_stats_packets, captured) if captured else total_stats_packets,
        "total_dashboard_packets": total_stats_packets,
        "dropped_packets": "N/A",
        "capture_errors": 0,
        "last_packet_time": capture.get("last_packet_time", ""),
        "updated_at": capture.get("updated_at", ""),
    }

    try:
        import psutil
        health["cpu_percent"] = psutil.cpu_percent(interval=0)
        health["memory_percent"] = psutil.virtual_memory().percent
        health["disk_percent"] = psutil.disk_usage(BASE_DIR).percent
    except Exception:
        health["cpu_percent"] = "N/A"
        health["memory_percent"] = "N/A"
        health["disk_percent"] = "N/A"
        health["resource_note"] = "Install psutil for CPU, memory, and disk usage"

    return jsonify(health)


@app.route("/model-monitoring")
def model_monitoring():
    return jsonify(prediction_summary())


@app.route("/production-readiness")
def production_readiness():
    return jsonify(get_production_readiness())


@app.route("/production/integrations")
def production_integrations():
    sensors = list_sensors()

    return jsonify(
        {
            "postgres": postgres_health(),
            "database": {
                "primary": storage_backend(),
                "postgres_primary": storage_backend() == "postgresql"
            },
            "geoip": {
                "enabled": bool(GEOIP_DB_PATH or GEOIP_ASN_DB_PATH),
                "status": "configured" if (GEOIP_DB_PATH or GEOIP_ASN_DB_PATH) else "not_configured",
                "city_database_path": GEOIP_DB_PATH,
                "asn_database_path": GEOIP_ASN_DB_PATH
            },
            "rbac": {
                "enabled": AUTH_ENABLED,
                "session_user": current_user(),
                "default_admin": "configured"
            },
            "distributed_sensors": {
                "enabled": True,
                "registered": len(sensors),
                "online": len([item for item in sensors if item.get("status") == "ONLINE"])
            }
        }
    )


@app.route("/sensors")
@require_role("analyst")
def sensors():
    return jsonify(list_sensors())


def valid_sensor_token():
    token = request.headers.get("X-Sensor-Token", "")
    remote_addr = request.remote_addr or ""

    if token == SENSOR_SHARED_TOKEN:
        return True

    return TRUST_LOCAL_SENSOR and remote_addr in {
        "127.0.0.1",
        "::1",
        "localhost"
    }


@app.route("/sensors/register", methods=["POST"])
def sensor_register():
    if not valid_sensor_token():
        return jsonify(
            {
                "status": "error",
                "message": "Invalid sensor token"
            }
        ), 401

    data = request.get_json(silent=True) or {}
    sensor_id = data.get("sensor_id", "").strip()

    if not sensor_id:
        return jsonify(
            {
                "status": "error",
                "message": "sensor_id is required"
            }
        ), 400

    register_sensor(
        sensor_id,
        data.get("hostname", ""),
        data.get("interface", ""),
        json.dumps(data.get("metadata", {}))
    )

    return jsonify(
        {
            "status": "success",
            "sensor": sensor_id
        }
    )


@app.route("/sensors/heartbeat", methods=["POST"])
def sensor_heartbeat():
    if not valid_sensor_token():
        return jsonify(
            {
                "status": "error",
                "message": "Invalid sensor token"
            }
        ), 401

    data = request.get_json(silent=True) or {}
    sensor_id = data.get("sensor_id", "").strip()

    if not sensor_id:
        return jsonify(
            {
                "status": "error",
                "message": "sensor_id is required"
            }
        ), 400

    heartbeat(
        sensor_id,
        data.get("packet_count", 0),
        data.get("status", "ONLINE"),
        data.get("interface", "")
    )

    return jsonify(
        {
            "status": "success",
            "sensor": sensor_id
        }
    )


@app.route("/logs")
def logs():
    category = (request.args.get("category") or "").lower()
    search = (request.args.get("q") or "").lower()
    include_noise = request.args.get("include_noise", "false").lower() == "true"
    limit = int(request.args.get("limit", 200))
    rows = []

    for alert in list_alerts(limit=limit):
        rows.append(
            {
                "timestamp": alert.get("timestamp"),
                "category": "Security",
                "message": (
                    f"{alert.get('severity')} {alert.get('threat')} "
                    f"{alert.get('source_ip')} -> {alert.get('destination_ip')}"
                ),
                "details": alert.get("basis", ""),
                "source": alert.get("engine", "ALERT")
            }
        )

    for event in load_domain_events(limit=limit, include_noise=include_noise):
        log_category = (
            "Network"
            if event.get("category") == "internet_domain"
            else "Diagnostics"
        )
        rows.append(
            {
                "timestamp": event.get("timestamp"),
                "category": log_category,
                "message": (
                    f"{event.get('domain')} "
                    f"{event.get('source_ip')} -> {event.get('destination_ip')}"
                ),
                "details": (
                    f"{event.get('evidence', '')}; "
                    f"classification={event.get('category', 'unknown')}"
                ),
                "source": "DOMAIN"
            }
        )

    capture = load_capture_status()
    rows.append(
        {
            "timestamp": capture.get("updated_at", ""),
            "category": "System",
            "message": (
                f"Sensor {capture.get('mode', 'REAL')} on "
                f"{capture.get('interface', 'default')}"
            ),
            "details": capture.get("debug", {}).get("reason", ""),
            "source": "SENSOR"
        }
    )

    for row in get_ip_list():
        rows.append(
            {
                "timestamp": row.get("created_at", ""),
                "category": "Firewall",
                "message": f"{row.get('list_type')} {row.get('ip')}",
                "details": row.get("reason", ""),
                "source": "FIREWALL"
            }
        )

    if category:
        rows = [row for row in rows if row["category"].lower() == category]

    if search:
        rows = [
            row
            for row in rows
            if search in json.dumps(row, default=str).lower()
        ]

    rows.sort(key=lambda row: row.get("timestamp") or "", reverse=True)

    return jsonify(rows[:limit])


@app.route("/incidents")
def incidents():
    return jsonify(get_incidents(request.args.get("limit", 50)))


@app.route("/suppressions")
def suppressions():
    return jsonify(list_suppressions())


@app.route("/export/alerts.csv")
def export_csv():
    csv_data = export_alerts_csv()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=threatshark_alerts.csv"
        }
    )


@app.route("/export/incident-report.pdf")
def export_incident_report():
    data, mimetype, filename = build_pdf_response()

    return Response(
        data,
        mimetype=mimetype,
        headers={
            "Content-Disposition": f"attachment; filename={filename}"
        }
    )


@app.route("/model-metrics")
def model_metrics():
    metrics_path = os.path.join(
        BASE_DIR,
        "models",
        "model_metrics.json"
    )

    if not os.path.exists(metrics_path):
        return jsonify(
            {
                "status": "missing",
                "message": "Train the model to generate model_metrics.json"
            }
        ), 404

    with open(metrics_path, "r") as f:
        return jsonify(json.load(f))


@app.route("/drift")
def drift():
    return jsonify(get_drift_summary())


@app.route("/explain/<int:alert_id>")
def explain_alert(alert_id):
    rows = list_alerts(limit=10000)
    alert = next((item for item in rows if item.get("id") == alert_id), None)

    if not alert:
        return jsonify({"status": "error", "message": "Alert not found"}), 404

    if alert.get("explainability"):
        try:
            explanation = json.loads(alert["explainability"])
        except json.JSONDecodeError:
            explanation = []
    else:
        explanation = []

    return jsonify(
        {
            "alert": alert,
            "explanation": explanation,
            "intel": enrich_ip(alert.get("source_ip", ""))
        }
    )


@app.route("/soc/ip-lists", methods=["GET"])
def ip_lists():
    return jsonify(get_ip_list(request.args.get("type") or None))


@app.route("/firewall")
def firewall_state():
    alerts = list_alerts(limit=200)
    events = []

    for alert in alerts:
        basis = alert.get("basis", "")

        if alert.get("engine") == "IOC" or "blocked" in basis.lower() or "firewall" in basis.lower():
            events.append(
                {
                    "timestamp": alert.get("timestamp", ""),
                    "source_ip": alert.get("source_ip", ""),
                    "destination_ip": alert.get("destination_ip", ""),
                    "destination_port": alert.get("destination_port", 0),
                    "protocol": alert.get("protocol", ""),
                    "action": "BLOCK" if "auto-blocked" in basis.lower() else "OBSERVE",
                    "rule": alert.get("threat", ""),
                    "details": basis
                }
            )

    return jsonify(
        {
            "blocked": get_ip_list("block"),
            "allowed": get_ip_list("allow"),
            "events": events,
            "audit": list_firewall_audit(100)
        }
    )


@app.route("/soc/ip-lists", methods=["POST"])
def ip_list_add():
    data = request.get_json() or {}
    ip = data.get("ip")
    list_type = data.get("list_type")

    if not ip or list_type not in {"allow", "block"}:
        return jsonify(
            {
                "status": "error",
                "message": "Provide ip and list_type allow/block"
            }
        ), 400

    upsert_ip(
        ip,
        list_type,
        data.get("reason", "")
    )

    firewall = None

    if list_type == "block":
        blocked, reason = block_ip(
            ip,
            "Manual Block",
            "CRITICAL"
        )
        firewall = {
            "blocked": blocked,
            "reason": reason
        }
    elif list_type == "allow":
        removed_rules = unblock_ip(ip)
        firewall = {
            "unblocked": bool(removed_rules),
            "removed_firewall_rules": removed_rules,
            "reason": "Allowlisted IP is removed from ThreatShark firewall block rules"
        }

    return jsonify(
        {
            "status": "success",
            "firewall": firewall,
            "items": get_ip_list()
        }
    )


@app.route("/soc/ip-lists/<ip>", methods=["DELETE"])
def ip_list_delete(ip):
    before = get_ip_list()
    removed_rules = unblock_ip(ip)
    remove_ip(ip)
    after = get_ip_list()
    removed_from_list = len(after) < len(before) or not any(
        item.get("ip") == ip for item in after
    )
    success = not (
        isinstance(removed_rules, list)
        and removed_rules
        and "requires Administrator" in str(removed_rules[0])
    )

    return jsonify(
        {
            "status": "success" if success else "partial",
            "message": (
                "IP removed from ThreatShark list and firewall unblock attempted"
                if success
                else "IP removed from ThreatShark list, but Windows Firewall unblock needs Administrator"
            ),
            "removed_from_list": removed_from_list,
            "removed_firewall_rules": removed_rules,
            "items": after
        }
    )


@app.route("/soc/ip-lists/<ip>/remove", methods=["POST"])
def ip_list_remove_post(ip):
    return ip_list_delete(ip)


@app.route("/test-alert")
def test_alert():
    if not demo_mode_active:
        return jsonify(
            {
                "status": "disabled",
                "message": "Enable Demo Mode before generating test alerts."
            }
        ), 403

    alert = store_and_emit(
        {
            "source_ip": "192.168.1.100",
            "destination_ip": "10.10.10.5",
            "protocol": "TCP",
            "source_port": 51515,
            "destination_port": 443,
            "packet_count": 2450,
            "byte_count": 1840000,
            "threat": "DDoS",
            "severity": "CRITICAL",
            "confidence": "99.8%",
            "engine": "TEST",
            "basis": "Synthetic SOC validation alert"
        }
    )

    return jsonify(
        {
            "status": "success",
            "alert": alert
        }
    )


@app.route("/simulate/<scenario>", methods=["POST", "GET"])
def simulate(scenario):
    if not demo_mode_active:
        return jsonify(
            {
                "status": "disabled",
                "message": "Enable Demo Mode before generating simulation alerts."
            }
        ), 403

    alert = store_and_emit(build_simulated_alert(scenario))

    return jsonify(
        {
            "status": "success",
            "alert": alert
        }
    )


@app.route("/demo-mode/status")
def demo_mode_status():
    return jsonify(
        {
            "enabled": demo_mode_active
        }
    )


@app.route("/demo-mode", methods=["POST", "GET"])
def demo_mode():
    global demo_mode_active

    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        if "enabled" in data:
            demo_mode_active = bool(data["enabled"])
            return jsonify(
                {
                    "status": "success",
                    "enabled": demo_mode_active
                }
            )

    if not demo_mode_active:
        return jsonify(
            {
                "status": "disabled",
                "message": "Enable Demo Mode before generating demo alerts."
            }
        ), 403

    generated = [
        store_and_emit(build_simulated_alert("portscan")),
        store_and_emit(build_simulated_alert("ddos")),
        store_and_emit(build_simulated_alert("bruteforce")),
    ]

    return jsonify(
        {
            "status": "success",
            "generated": generated
        }
    )


@app.route("/clear-demo-data", methods=["POST"])
@require_token
def clear_demo_data():
    deleted = clear_demo_alerts()

    return jsonify(
        {
            "status": "success",
            "deleted": deleted
        }
    )


@app.route("/pcap-replay", methods=["POST"])
def pcap_replay():
    upload = request.files.get("pcap")

    if not upload:
        return jsonify(
            {
                "status": "error",
                "message": "Upload a pcap file with form field 'pcap'"
            }
        ), 400

    upload_dir = os.path.join(BASE_DIR, "data", "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    path = os.path.join(upload_dir, upload.filename)
    upload.save(path)

    results = replay_pcap(
        path,
        model,
        normalize_threat,
        explain_prediction
    )

    emitted = []
    network_logs = []
    for result in results:
        network_logs.append(
            {
                **result,
                "source_domain": result.get("source_domain")
                or reverse_dns(result.get("source_ip", "")),
                "destination_domain": result.get("destination_domain")
                or reverse_dns(result.get("destination_ip", "")),
                "severity": result.get(
                    "severity",
                    severity_from_confidence(result["confidence"])
                ),
                "confidence": confidence_text(result["confidence"]),
                "engine": result.get("engine", "PCAP"),
                "basis": result.get(
                    "basis",
                    "PCAP replay analyzed stored packet capture flow"
                ),
                "explainability": explain_to_text(result.get("explainability", []))
            }
        )

        if result["threat"] == "Benign":
            continue

        alert = store_and_emit(
            {
                **result,
                "severity": result.get(
                    "severity",
                    severity_from_confidence(result["confidence"])
                ),
                "confidence": confidence_text(result["confidence"]),
                "engine": result.get("engine", "PCAP"),
                "basis": result.get(
                    "basis",
                    "PCAP replay classified stored packet capture flow"
                ),
                "explainability": explain_to_text(result.get("explainability", []))
            }
        )
        emitted.append(alert)

    return jsonify(
        {
            "status": "success",
            "flows_analyzed": len(results),
            "alerts_generated": len(emitted),
            "network_logs": network_logs,
            "alerts": emitted
        }
    )


@app.route("/live-alert", methods=["POST"])
def live_alert():
    data = request.get_json()

    if not data:
        return jsonify(
            {
                "status": "error",
                "message": "No data received"
            }
        ), 400

    alert = store_and_emit(data)

    return jsonify(
        {
            "status": "success",
            "alert": alert
        }
    )


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()

    if not data:
        return jsonify({"error": "No JSON received"}), 400

    if isinstance(data, dict):
        input_df = pd.DataFrame([data])
    elif isinstance(data, list):
        input_df = pd.DataFrame(data)
    else:
        return jsonify({"error": "Invalid input"}), 400

    missing = [
        col
        for col in FEATURE_COLUMNS
        if col not in input_df.columns
    ]

    if missing:
        return jsonify(
            {
                "error": "Missing features",
                "missing": missing
            }
        ), 400

    input_df = input_df[FEATURE_COLUMNS]
    predictions = model.predict(input_df)
    probabilities = model.predict_proba(input_df).max(axis=1)

    results = []

    for pred, conf in zip(predictions, probabilities):
        threat_name = normalize_threat(pred)
        severity = "LOW" if threat_name == "Benign" else severity_from_confidence(conf)
        record_prediction(
            "API",
            threat_name,
            float(conf),
            severity,
            "API Prediction",
            ""
        )

        result = {
            "prediction": str(pred),
            "threat": threat_name,
            "confidence": round(float(conf), 4),
            "severity": severity,
            "mitre": get_mitre(threat_name),
            "explainability": explain_prediction(
                model,
                input_df.iloc[len(results)].to_dict()
            )
        }

        if threat_name != "Benign":
            store_and_emit(
                {
                    "source_ip": "API Prediction",
                    "threat": threat_name,
                    "severity": severity,
                    "confidence": confidence_text(conf),
                    "engine": "ML",
                    "basis": "Prediction API classified supplied feature vector",
                    "explainability": explain_to_text(result["explainability"])
                }
            )

        results.append(result)

    return jsonify(
        {
            "status": "success",
            "results": results
        }
    )


@socketio.on("connect")
def handle_connect():
    logger.info("Dashboard connected")


@socketio.on("disconnect")
def handle_disconnect():
    logger.info("Dashboard disconnected")


if __name__ == "__main__":
    print("\n")
    print("=" * 60)
    print(" ThreatShark AI SOC Platform ")
    print("=" * 60)
    print(f" Dashboard  : http://127.0.0.1:{APP_PORT}")
    print(" Health     : /health")
    print(" Features   : /features")
    print(" Alerts     : /alerts")
    print(" Summary    : /summary")
    print(" Export     : /export/alerts.csv")
    print(" Test Alert : /test-alert")
    print("=" * 60)
    print("\n")

    socketio.run(
        app,
        host=APP_HOST,
        port=APP_PORT,
        debug=APP_DEBUG,
        allow_unsafe_werkzeug=True
    )
