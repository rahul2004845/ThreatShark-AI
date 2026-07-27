import json
import os
import time
from collections import defaultdict

# =====================================
# CONFIGURATION
# =====================================

STATS_FILE = "traffic_stats.json"

# =====================================
# DEFAULT STATS
# =====================================

DEFAULT_STATS = {
    "total_packets": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "pps": 0,
    "unique_ips": 0,
    "top_sources": {},
    "top_tcp_ports": {},
    "top_udp_ports": {},
    "recent_connections": [],
    "last_connection": {},
    "threat_score": 0,
    "mitre_hits": 0
}

# =====================================
# GLOBAL VARIABLES
# =====================================

start_time = time.time()
source_ips = defaultdict(int)
tcp_ports = defaultdict(int)
udp_ports = defaultdict(int)
connection_counts = defaultdict(int)


SERVICE_NAMES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS/QUIC",
    445: "SMB",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
    3389: "RDP"
}


def service_name(port):
    return SERVICE_NAMES.get(int(port or 0), f"Port {int(port or 0)}")


def _with_defaults(stats):
    merged = DEFAULT_STATS.copy()
    merged.update(stats or {})
    return merged

# =====================================
# LOAD STATS
# =====================================

def load_stats():

    if not os.path.exists(STATS_FILE):
        save_stats(DEFAULT_STATS)
        return DEFAULT_STATS.copy()

    try:

        with open(STATS_FILE, "r") as f:
            return _with_defaults(json.load(f))

    except Exception as e:

        print(f"[ERROR] Loading stats: {e}")

        return DEFAULT_STATS.copy()

# =====================================
# SAVE STATS
# =====================================

def save_stats(stats):

    try:

        with open(STATS_FILE, "w") as f:

            json.dump(
                stats,
                f,
                indent=4
            )

    except Exception as e:

        print(f"[ERROR] Saving stats: {e}")

# =====================================
# UPDATE LIVE STATS
# =====================================

def update_stats(packet, protocol, src, dst="", dst_port=0):

    stats = load_stats()

    # -----------------------------
    # Packet Counters
    # -----------------------------

    stats["total_packets"] += 1

    if protocol == "TCP":

        stats["tcp"] += 1

    elif protocol == "UDP":

        stats["udp"] += 1

    elif protocol == "ICMP":

        stats["icmp"] += 1

    port = int(dst_port or 0)

    if protocol == "TCP" and port > 0:
        tcp_ports[port] += 1
        stats["top_tcp_ports"] = {
            f"{port} {service_name(port)}": count
            for port, count in sorted(
                tcp_ports.items(),
                key=lambda x: x[1],
                reverse=True
            )[:8]
        }

    elif protocol == "UDP" and port > 0:
        udp_ports[port] += 1
        stats["top_udp_ports"] = {
            f"{port} {service_name(port)}": count
            for port, count in sorted(
                udp_ports.items(),
                key=lambda x: x[1],
                reverse=True
            )[:8]
        }

    if dst:
        connection_key = (
            src,
            dst,
            protocol,
            port,
            service_name(port) if port else protocol
        )
        connection_counts[connection_key] += 1
        stats["last_connection"] = {
            "source_ip": src,
            "destination_ip": dst,
            "protocol": protocol,
            "destination_port": port,
            "service": service_name(port) if port else protocol
        }
        stats["recent_connections"] = [
            {
                "source_ip": key[0],
                "destination_ip": key[1],
                "protocol": key[2],
                "destination_port": key[3],
                "service": key[4],
                "count": value
            }
            for key, value in sorted(
                connection_counts.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
        ]

    # -----------------------------
    # Source Tracking
    # -----------------------------

    source_ips[src] += 1

    stats["unique_ips"] = len(
        source_ips
    )

    stats["top_sources"] = dict(

        sorted(

            source_ips.items(),

            key=lambda x: x[1],

            reverse=True

        )[:5]

    )

    # -----------------------------
    # Packets Per Second
    # -----------------------------

    runtime = max(

        time.time() - start_time,

        1

    )

    stats["pps"] = round(

        stats["total_packets"]
        /
        runtime,

        2

    )

    save_stats(stats)

# =====================================
# THREAT SCORE
# =====================================

def increase_threat_score(severity):

    stats = load_stats()

    if severity == "CRITICAL":

        stats["threat_score"] += 10

    elif severity == "HIGH":

        stats["threat_score"] += 5

    elif severity == "MEDIUM":

        stats["threat_score"] += 2

    else:

        stats["threat_score"] += 1

    save_stats(stats)

# =====================================
# MITRE COUNTER
# =====================================

def increase_mitre_hits():

    stats = load_stats()

    stats["mitre_hits"] += 1

    save_stats(stats)

# =====================================
# RESET STATS
# =====================================

def reset_stats():

    global source_ips
    global start_time
    global tcp_ports
    global udp_ports
    global connection_counts

    source_ips = defaultdict(int)
    tcp_ports = defaultdict(int)
    udp_ports = defaultdict(int)
    connection_counts = defaultdict(int)

    start_time = time.time()

    save_stats(
        DEFAULT_STATS.copy()
    )

# =====================================
# GET STATS
# =====================================

def get_stats():

    return load_stats()

# =====================================
# INITIALIZE FILE
# =====================================

if not os.path.exists(STATS_FILE):

    save_stats(
        DEFAULT_STATS.copy()
    )
