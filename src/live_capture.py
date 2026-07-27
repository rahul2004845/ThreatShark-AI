from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
from ai_detector import predict_traffic
from alert_store import is_suppressed, save_feature_sample
from app_logging import get_logger
from behavior_detector import analyze_packet, get_debug_snapshot
from capture_state import load_capture_config
from config import (
    ALERT_COOLDOWN_SECONDS,
    MIN_ML_ALERT_CONFIDENCE,
    MODEL_PATH,
    MONITOR_LOCAL_HOST,
    SCAPY_INTERFACE,
    SENSOR_SHARED_TOKEN,
    SUPPRESS_INFRASTRUCTURE_ALERTS,
)
from domain_monitor import record_domain
from enterprise_store import record_prediction
from explainability import explain_prediction, explain_to_text
from feature_extractor import extract_features
from firewall_blocker import block_ip, get_local_ips
from flow_builder import get_completed_flows, update_flow
from live_stats import update_stats
from mitre_mapper import normalize_threat
from soc_controls import get_ip_status

import requests
import os
import socket
import ipaddress
import time
import joblib

# =====================================
# CONFIG
# =====================================

DASHBOARD_BASE_URL = os.getenv("DASHBOARD_BASE_URL", "http://127.0.0.1:5000")
DASHBOARD_URL = f"{DASHBOARD_BASE_URL}/live-alert"
CAPTURE_STATUS_URL = f"{DASHBOARD_BASE_URL}/capture/status"
SENSOR_REGISTER_URL = f"{DASHBOARD_BASE_URL}/sensors/register"
SENSOR_HEARTBEAT_URL = f"{DASHBOARD_BASE_URL}/sensors/heartbeat"
SENSOR_ID = os.getenv("SENSOR_ID", socket.gethostname())

last_alert = {}
packet_total = 0
last_status_sent = 0

COOLDOWN_SECONDS = ALERT_COOLDOWN_SECONDS

logger = get_logger("live_capture")
explain_model = joblib.load(MODEL_PATH)
selected_interface = SCAPY_INTERFACE or load_capture_config().get("interface", "")


INFRASTRUCTURE_UDP_PORTS = {
    67,    # DHCP server
    68,    # DHCP client
    137,   # NetBIOS name service
    138,   # NetBIOS datagram
    1900,  # SSDP
    5353,  # mDNS
    5355,  # LLMNR
}
COMMON_SERVER_PORTS = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995,
    1433, 3306, 3389, 5432, 8080, 8443
}
EPHEMERAL_PORT_START = 49152


def _is_broadcast_or_multicast(ip_value):
    try:
        parsed = ipaddress.ip_address(str(ip_value))
    except ValueError:
        return True

    return (
        parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
        or str(parsed) == "255.255.255.255"
    )


def is_infrastructure_noise(src_ip, dst_ip, protocol, src_port, dst_port):
    if not SUPPRESS_INFRASTRUCTURE_ALERTS:
        return False

    src_port = int(src_port or 0)
    dst_port = int(dst_port or 0)

    if _is_broadcast_or_multicast(dst_ip):
        return True

    if protocol == "UDP" and (
        src_port in INFRASTRUCTURE_UDP_PORTS
        or dst_port in INFRASTRUCTURE_UDP_PORTS
    ):
        return True

    if protocol == "ICMP" and _is_broadcast_or_multicast(dst_ip):
        return True

    return False


def is_tcp_syn_without_ack(tcp_flags):
    text = str(tcp_flags or "")
    return "S" in text and "A" not in text


def is_probable_server_response(protocol, src_port, dst_port, tcp_flags=None):
    src_port = int(src_port or 0)
    dst_port = int(dst_port or 0)

    if dst_port < EPHEMERAL_PORT_START:
        return False

    if protocol == "TCP":
        return src_port in COMMON_SERVER_PORTS and not is_tcp_syn_without_ack(tcp_flags)

    if protocol == "UDP":
        return src_port in COMMON_SERVER_PORTS

    return False


def is_initiating_inbound_attempt(protocol, src_port, dst_port, tcp_flags=None):
    if protocol == "TCP":
        return is_tcp_syn_without_ack(tcp_flags)

    return int(dst_port or 0) < EPHEMERAL_PORT_START


def is_local_target(ip_value):
    return str(ip_value or "") in get_local_ips()


def sensor_headers():
    return {
        "X-Sensor-Token": SENSOR_SHARED_TOKEN
    }


def register_this_sensor():
    try:
        requests.post(
            SENSOR_REGISTER_URL,
            json={
                "sensor_id": SENSOR_ID,
                "hostname": socket.gethostname(),
                "interface": selected_interface or "default",
                "metadata": {
                    "mode": "REAL",
                    "collector": "scapy"
                }
            },
            headers=sensor_headers(),
            timeout=2
        )
    except Exception as exc:
        logger.warning(f"Sensor registration failed: {exc}")


def send_sensor_heartbeat():
    try:
        requests.post(
            SENSOR_HEARTBEAT_URL,
            json={
                "sensor_id": SENSOR_ID,
                "status": "ONLINE",
                "interface": selected_interface or "default",
                "packet_count": packet_total
            },
            headers=sensor_headers(),
            timeout=2
        )
    except Exception as exc:
        logger.debug(f"Sensor heartbeat failed: {exc}")


def _decode_dns_name(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore").rstrip(".")

    return str(value or "").rstrip(".")


def _extract_http_host(payload):
    try:
        text = payload.decode("iso-8859-1", errors="ignore")
    except Exception:
        return ""

    if not text.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ")):
        return ""

    for line in text.split("\r\n"):
        if line.lower().startswith("host:"):
            return line.split(":", 1)[1].strip()

    return ""


def _extract_tls_sni(payload):
    try:
        if len(payload) < 43 or payload[0] != 0x16:
            return ""

        index = 5
        if payload[index] != 0x01:
            return ""

        index += 4
        index += 2 + 32
        session_id_length = payload[index]
        index += 1 + session_id_length
        cipher_length = int.from_bytes(payload[index:index + 2], "big")
        index += 2 + cipher_length
        compression_length = payload[index]
        index += 1 + compression_length
        extensions_length = int.from_bytes(payload[index:index + 2], "big")
        index += 2
        end = index + extensions_length

        while index + 4 <= end:
            extension_type = int.from_bytes(payload[index:index + 2], "big")
            extension_length = int.from_bytes(payload[index + 2:index + 4], "big")
            index += 4

            if extension_type == 0:
                sni_data = payload[index:index + extension_length]
                if len(sni_data) >= 5:
                    name_length = int.from_bytes(sni_data[3:5], "big")
                    return sni_data[5:5 + name_length].decode("utf-8", errors="ignore")

            index += extension_length
    except Exception:
        return ""

    return ""


def extract_and_record_domains(packet, src_ip, dst_ip, protocol, dst_port):
    if DNS in packet and packet[DNS].qd:
        query = packet[DNSQR].qname
        record_domain(
            _decode_dns_name(query),
            src_ip,
            dst_ip,
            protocol,
            "DNS Request"
        )

    if Raw not in packet:
        return

    payload = bytes(packet[Raw].load)

    if protocol == "TCP" and int(dst_port or 0) == 80:
        host = _extract_http_host(payload)
        if host:
            record_domain(host, src_ip, dst_ip, protocol, "HTTP Host Header")

    if protocol == "TCP" and int(dst_port or 0) == 443:
        sni = _extract_tls_sni(payload)
        if sni:
            record_domain(sni, src_ip, dst_ip, protocol, "TLS SNI")


def _alert_key(source_ip, threat, engine):
    return (
        source_ip,
        threat,
        engine
    )


def is_in_cooldown(source_ip, threat, engine, current_time):
    key = _alert_key(
        source_ip,
        threat,
        engine
    )

    return (
        key in last_alert
        and current_time - last_alert[key] < COOLDOWN_SECONDS
    )


def mark_alert(source_ip, threat, engine, current_time):
    last_alert[
        _alert_key(
            source_ip,
            threat,
            engine
        )
    ] = current_time


def send_capture_status(force=False):
    global last_status_sent

    current_time = time.time()

    if not force and current_time - last_status_sent < 2:
        return

    last_status_sent = current_time

    try:
        requests.post(
            CAPTURE_STATUS_URL,
            json={
                "running": True,
                "interface": selected_interface or "default",
                "packet_count": packet_total,
                "last_packet_time": time.strftime(
                    "%Y-%m-%dT%H:%M:%S",
                    time.localtime(current_time)
                ),
                "mode": "REAL",
                "debug": get_debug_snapshot()
            },
            timeout=2
        )
        send_sensor_heartbeat()
    except Exception as exc:
        logger.error(f"Capture status update failed: {exc}")


def block_if_needed(source_ip, threat, severity, basis):
    blocked, reason = block_ip(
        source_ip,
        threat,
        severity
    )

    if blocked:
        return f"{basis}; auto-blocked: {reason}"

    return f"{basis}; not blocked: {reason}"

# =====================================
# SEND ALERT
# =====================================

def send_alert(
    source_ip,
    threat,
    severity,
    confidence,
    engine="RULE",
    basis="",
    destination_ip="",
    protocol="",
    source_port=0,
    destination_port=0,
    packet_count=0,
    byte_count=0,
    explainability=""
):

    try:

        requests.post(

            DASHBOARD_URL,

            json={

                "ip": source_ip,

                "source_ip": source_ip,

                "destination_ip": destination_ip,

                "threat": threat,

                "severity": severity,

                "confidence": confidence

                ,

                "engine": engine,

                "basis": basis,

                "protocol": protocol,

                "source_port": source_port,

                "destination_port": destination_port,

                "packet_count": packet_count,

                "byte_count": byte_count,

                "explainability": explainability

            },

            timeout=3

        )

    except Exception as e:

        logger.error(f"Alert send failed: {e}")

# =====================================
# AI FLOW DETECTION
# =====================================

def severity_from_confidence(confidence):

    if confidence >= 0.95:
        return "CRITICAL"

    if confidence >= 0.85:
        return "HIGH"

    if confidence >= 0.70:
        return "MEDIUM"

    return "LOW"


def process_completed_flows():

    for flow in get_completed_flows():
        src_ip = flow.get(
            "src_ip",
            "Unknown"
        )

        if get_ip_status(src_ip) == "allow":
            continue

        if not MONITOR_LOCAL_HOST and src_ip in get_local_ips():
            continue

        if is_infrastructure_noise(
            src_ip,
            flow.get("dst_ip", ""),
            flow.get("protocol", ""),
            flow.get("src_port", 0),
            flow.get("dst_port", 0)
        ):
            continue

        features = extract_features(flow)

        prediction, confidence = predict_traffic(features)

        threat = normalize_threat(prediction)
        record_prediction(
            "LIVE_ML",
            threat,
            float(confidence),
            severity_from_confidence(float(confidence)),
            src_ip,
            flow.get("dst_ip", "")
        )

        if threat == "Benign":
            continue

        if float(confidence) < MIN_ML_ALERT_CONFIDENCE:
            continue

        save_feature_sample(threat, features)

        if is_suppressed(src_ip, threat):
            continue

        current_time = time.time()

        if is_in_cooldown(src_ip, threat, "ML", current_time):
            continue

        severity = severity_from_confidence(
            float(confidence)
        )

        confidence_text = f"{round(float(confidence) * 100, 2)}%"

        print(
            f"[AI {severity}] "
            f"{src_ip} -> {flow.get('dst_ip')} | "
            f"{flow.get('protocol')} | "
            f"{threat} | "
            f"Confidence={confidence_text}"
        )

        send_alert(
            src_ip,
            threat,
            severity,
            confidence_text,
            "ML",
            block_if_needed(
                src_ip,
                threat,
                severity,
                f"Random Forest classified completed network flow as {threat}"
            ),
            flow.get("dst_ip", ""),
            flow.get("protocol", ""),
            flow.get("src_port", 0),
            flow.get("dst_port", 0),
            flow.get("packet_count", 0),
            flow.get("byte_count", 0),
            explain_to_text(
                explain_prediction(
                    explain_model,
                    features
                )
            )
        )

        mark_alert(src_ip, threat, "ML", current_time)
# =====================================
# PACKET HANDLER
# =====================================

def packet_callback(packet):
    global packet_total

    try:
        packet_total += 1
        send_capture_status()

        if IP not in packet:
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        source_status = get_ip_status(src_ip)

        if source_status == "allow":
            return

        src_port = 0
        dst_port = 0
        tcp_flags = None

        protocol = "OTHER"

        # -----------------------
        # Protocol Detection
        # -----------------------

        if TCP in packet:

            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            tcp_flags = packet[TCP].flags

        elif UDP in packet:

            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        elif ICMP in packet:

            protocol = "ICMP"

        extract_and_record_domains(
            packet,
            src_ip,
            dst_ip,
            protocol,
            dst_port
        )

        # -----------------------
        # Update Statistics
        # -----------------------

        update_stats(
            packet,
            protocol,
            src_ip,
            dst_ip,
            dst_port
        )

        if is_infrastructure_noise(
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port
        ):
            return

        if is_probable_server_response(
            protocol,
            src_port,
            dst_port,
            tcp_flags
        ):
            return

        update_flow(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            len(packet),
            tcp_flags
        )

        process_completed_flows()

        current_time = time.time()

        # -----------------------
        # Behavior Detection
        # -----------------------

        detection = analyze_packet(
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            len(packet),
            tcp_flags
        )

        if detection:

            threat = detection["threat"]
            severity = detection["severity"]
            confidence = detection["confidence"]
            basis = detection["basis"]

            if is_in_cooldown(
                src_ip,
                threat,
                "BEHAVIOR",
                current_time
            ):
                return

            if is_suppressed(src_ip, threat):
                return

            print(
                f"[{severity}] "
                f"{src_ip} | "
                f"{protocol} | "
                f"{threat} | "
                f"{basis}"
            )

            send_alert(

                src_ip,

                threat,

                severity,

                confidence,

                "BEHAVIOR",

                block_if_needed(
                    src_ip,
                    threat,
                    severity,
                    basis
                ),

                dst_ip,

                protocol,

                src_port,

                dst_port,

                detection.get("packet_count", 1),

                detection.get("byte_count", len(packet))


            )

            mark_alert(
                src_ip,
                threat,
                "BEHAVIOR",
                current_time
            )

        if source_status == "block":
            if not is_local_target(dst_ip):
                return

            if not is_initiating_inbound_attempt(
                protocol,
                src_port,
                dst_port,
                tcp_flags
            ):
                return

            if not is_in_cooldown(
                src_ip,
                "Blocklisted Source",
                "IOC",
                current_time
            ):
                block_basis = block_if_needed(
                    src_ip,
                    "Blocklisted Source",
                    "CRITICAL",
                    "Source IP matched local blocklist"
                )

                send_alert(
                    src_ip,
                    "Blocklisted Source",
                    "CRITICAL",
                    "100%",
                    "IOC",
                    block_basis,
                    dst_ip,
                    protocol,
                    src_port,
                    dst_port,
                    1,
                    len(packet)
                )
                mark_alert(
                    src_ip,
                    "Blocklisted Source",
                    "IOC",
                    current_time
                )

    except Exception as e:

        print(
            f"[ERROR] Packet Processing: {e}"
        )

# =====================================
# START CAPTURE
# =====================================

print("\n")
print("=" * 60)
print(" ThreatShark AI Live Network Monitor ")
print("=" * 60)
print(" Capturing Live Traffic...")
print(" Dashboard: http://127.0.0.1:5000")
print(f" Interface: {selected_interface or 'Scapy default'}")
print("=" * 60)
print("\n")

register_this_sensor()
send_capture_status(force=True)

sniff(

    prn=packet_callback,

    store=False,

    iface=selected_interface or None

)
