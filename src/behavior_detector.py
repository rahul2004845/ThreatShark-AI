import time
import ipaddress
from collections import defaultdict, deque

from config import (
    BEHAVIOR_WINDOW_SECONDS,
    MONITOR_LOCAL_HOST,
    RULE_ENGINE_ENABLED,
    SUPPRESS_INFRASTRUCTURE_ALERTS,
)
from firewall_blocker import get_local_ips


events_by_source = defaultdict(deque)
last_debug = {
    "last_source_ip": "",
    "last_destination_ip": "",
    "last_protocol": "",
    "last_destination_port": 0,
    "syn_count": 0,
    "unique_ports_seen": 0,
    "reason": "No packets analyzed yet"
}


def _remember_debug(
    src_ip,
    dst_ip,
    protocol,
    dst_port,
    syn_count,
    unique_ports_seen,
    reason
):
    last_debug.update(
        {
            "last_source_ip": src_ip,
            "last_destination_ip": dst_ip,
            "last_protocol": protocol,
            "last_destination_port": int(dst_port or 0),
            "syn_count": int(syn_count or 0),
            "unique_ports_seen": int(unique_ports_seen or 0),
            "reason": reason
        }
    )


def get_debug_snapshot():
    return last_debug.copy()


def _is_syn(flags):
    text = str(flags or "")
    return "S" in text and "A" not in text


def _is_ack(flags):
    return "A" in str(flags or "")


INFRASTRUCTURE_UDP_PORTS = {67, 68, 137, 138, 1900, 5353, 5355}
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


def _is_infrastructure_noise(dst_ip, protocol, src_port, dst_port):
    if not SUPPRESS_INFRASTRUCTURE_ALERTS:
        return False

    src_port = int(src_port or 0)
    dst_port = int(dst_port or 0)

    if _is_broadcast_or_multicast(dst_ip):
        return True

    return (
        protocol == "UDP"
        and (
            src_port in INFRASTRUCTURE_UDP_PORTS
            or dst_port in INFRASTRUCTURE_UDP_PORTS
        )
    )


def _is_probable_server_response(protocol, src_port, dst_port, tcp_flags=None):
    src_port = int(src_port or 0)
    dst_port = int(dst_port or 0)

    if dst_port < EPHEMERAL_PORT_START:
        return False

    if protocol == "TCP":
        return src_port in COMMON_SERVER_PORTS and not _is_syn(tcp_flags)

    if protocol == "UDP":
        return src_port in COMMON_SERVER_PORTS

    return False


def _confidence(score, floor=0.70, ceiling=0.98):
    bounded = max(floor, min(score, ceiling))
    return f"{round(bounded * 100, 2)}%"


def _severity(score):
    if score >= 0.95:
        return "CRITICAL"
    if score >= 0.85:
        return "HIGH"
    if score >= 0.70:
        return "MEDIUM"
    return "LOW"


def analyze_packet(
    src_ip,
    dst_ip,
    protocol,
    src_port,
    dst_port,
    packet_size,
    tcp_flags=None
):
    if not RULE_ENGINE_ENABLED:
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            0,
            0,
            "Behavior engine disabled"
        )
        return None

    if _is_infrastructure_noise(dst_ip, protocol, src_port, dst_port):
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            0,
            0,
            "Ignored infrastructure broadcast/multicast/local-discovery traffic"
        )
        return None

    if _is_probable_server_response(protocol, src_port, dst_port, tcp_flags):
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            0,
            0,
            (
                "Ignored probable server response traffic: source service "
                f"port {src_port} to client ephemeral port {dst_port}"
            )
        )
        return None

    if not MONITOR_LOCAL_HOST and src_ip in get_local_ips():
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            0,
            0,
            "Ignored because source IP is this sensor host and MONITOR_LOCAL_HOST=false"
        )
        return None

    now = time.time()
    window = events_by_source[src_ip]

    window.append(
        {
            "time": now,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": int(src_port or 0),
            "dst_port": int(dst_port or 0),
            "size": int(packet_size or 0),
            "syn": _is_syn(tcp_flags),
            "ack": _is_ack(tcp_flags),
        }
    )

    while window and now - window[0]["time"] > BEHAVIOR_WINDOW_SECONDS:
        window.popleft()

    events = list(window)
    packet_count = len(events)
    byte_count = sum(item["size"] for item in events)
    tcp_events = [item for item in events if item["protocol"] == "TCP"]
    udp_events = [item for item in events if item["protocol"] == "UDP"]
    icmp_events = [item for item in events if item["protocol"] == "ICMP"]
    syn_events = [item for item in tcp_events if item["syn"]]

    unique_dst_ports = {
        item["dst_port"]
        for item in syn_events
        if item["dst_port"] > 0
    }
    unique_dst_ips = {
        item["dst_ip"]
        for item in syn_events
    }
    sensitive_ports = {21, 22, 23, 25, 80, 110, 139, 143, 389, 443, 445, 3389}
    sensitive_hits = [
        item
        for item in syn_events
        if item["dst_port"] in sensitive_ports
    ]

    no_alert_reason = (
        f"No alert: {len(syn_events)} TCP SYNs, {len(tcp_events)} TCP packets, "
        f"and {len(unique_dst_ports)} SYN destination ports in "
        f"{BEHAVIOR_WINDOW_SECONDS}s; PortScan requires initiating SYN "
        "traffic with >=30 SYNs and >=20 destination service ports"
    )

    if len(unique_dst_ports) >= 20 and len(syn_events) >= 30:
        score = min(0.70 + len(unique_dst_ports) / 80, 0.98)
        reason = (
            f"Alert fired: {len(unique_dst_ports)} unique destination ports "
            f"and {len(syn_events)} TCP SYNs in {BEHAVIOR_WINDOW_SECONDS}s"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "PortScan",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"Sliding-window scan behavior: {len(unique_dst_ports)} "
                f"unique destination ports and {len(syn_events)} TCP SYNs "
                f"in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    if len(unique_dst_ips) >= 60 and len(syn_events) >= 90:
        score = min(0.72 + len(unique_dst_ips) / 160, 0.96)
        reason = (
            f"Alert fired: horizontal scan with {len(unique_dst_ips)} "
            f"destination IPs and {len(syn_events)} TCP SYNs"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "PortScan",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"Horizontal scan behavior: {len(unique_dst_ips)} "
                f"unique destination IPs and {len(syn_events)} TCP SYNs "
                f"in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    if len(sensitive_hits) >= 80:
        score = min(0.76 + len(sensitive_hits) / 180, 0.95)
        reason = (
            f"Alert fired: {len(sensitive_hits)} sensitive-service "
            f"connection attempts in {BEHAVIOR_WINDOW_SECONDS}s"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "Brute Force",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"Repeated connection attempts to sensitive services: "
                f"{len(sensitive_hits)} SYN packets in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    if len(icmp_events) >= 500:
        score = min(0.78 + len(icmp_events) / 1000, 0.98)
        reason = (
            f"Alert fired: {len(icmp_events)} ICMP packets in "
            f"{BEHAVIOR_WINDOW_SECONDS}s"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "DoS",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"ICMP flood behavior: {len(icmp_events)} ICMP packets "
                f"in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    if len(udp_events) >= 1200:
        score = min(0.78 + len(udp_events) / 1600, 0.98)
        reason = (
            f"Alert fired: {len(udp_events)} UDP packets in "
            f"{BEHAVIOR_WINDOW_SECONDS}s"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "DDoS",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"UDP flood behavior: {len(udp_events)} UDP packets "
                f"in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    if len(syn_events) >= 1000:
        score = min(0.80 + len(syn_events) / 1800, 0.98)
        reason = (
            f"Alert fired: {len(syn_events)} TCP SYN packets in "
            f"{BEHAVIOR_WINDOW_SECONDS}s"
        )
        _remember_debug(
            src_ip,
            dst_ip,
            protocol,
            dst_port,
            len(syn_events),
            len(unique_dst_ports),
            reason
        )
        return {
            "threat": "DDoS",
            "severity": _severity(score),
            "confidence": _confidence(score),
            "basis": (
                f"TCP SYN flood behavior: {len(syn_events)} SYN packets "
                f"in {BEHAVIOR_WINDOW_SECONDS}s"
            ),
            "packet_count": packet_count,
            "byte_count": byte_count,
        }

    _remember_debug(
        src_ip,
        dst_ip,
        protocol,
        dst_port,
        len(syn_events),
        len(unique_dst_ports),
        no_alert_reason
    )

    return None
