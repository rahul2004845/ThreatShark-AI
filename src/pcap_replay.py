from feature_extractor import extract_features
from flow_builder import finalize_flow, update_flow, flows


SENSITIVE_PORTS = {21, 22, 23, 25, 80, 110, 139, 143, 389, 443, 445, 3389}


def _is_syn(flags):
    text = str(flags or "")
    return "S" in text and "A" not in text


def _severity(confidence):
    if confidence >= 0.95:
        return "CRITICAL"
    if confidence >= 0.85:
        return "HIGH"
    if confidence >= 0.70:
        return "MEDIUM"
    return "LOW"


def _add_packet_observation(groups, src_ip, dst_ip, protocol, src_port, dst_port, size, flags):
    key = (src_ip, dst_ip)
    group = groups.setdefault(
        key,
        {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "packet_count": 0,
            "byte_count": 0,
            "tcp_count": 0,
            "udp_count": 0,
            "icmp_count": 0,
            "syn_count": 0,
            "sensitive_hits": 0,
            "ports": set(),
            "protocols": set(),
            "last_protocol": protocol,
            "last_source_port": int(src_port or 0),
            "last_destination_port": int(dst_port or 0)
        }
    )

    group["packet_count"] += 1
    group["byte_count"] += int(size or 0)
    group["protocols"].add(protocol)
    group["last_protocol"] = protocol
    group["last_source_port"] = int(src_port or 0)
    group["last_destination_port"] = int(dst_port or 0)

    if protocol == "TCP":
        group["tcp_count"] += 1
        if int(dst_port or 0) > 0:
            group["ports"].add(int(dst_port or 0))
        if _is_syn(flags):
            group["syn_count"] += 1
            if int(dst_port or 0) in SENSITIVE_PORTS:
                group["sensitive_hits"] += 1
    elif protocol == "UDP":
        group["udp_count"] += 1
    elif protocol == "ICMP":
        group["icmp_count"] += 1


def _behavior_results(groups):
    results = []

    for group in groups.values():
        unique_ports = len(group["ports"])
        threat = "Benign"
        confidence = 0.30
        basis = (
            f"PCAP flow observed {group['packet_count']} packets, "
            f"{group['tcp_count']} TCP, {group['udp_count']} UDP, "
            f"{group['icmp_count']} ICMP, {unique_ports} unique TCP ports"
        )

        if (
            (group["syn_count"] >= 20 and unique_ports >= 15)
            or (group["tcp_count"] >= 25 and unique_ports >= 20)
        ):
            threat = "PortScan"
            confidence = min(0.72 + unique_ports / 90, 0.97)
            basis = (
                f"PCAP behavior: {group['source_ip']} scanned "
                f"{unique_ports} TCP destination ports on "
                f"{group['destination_ip']} using {group['tcp_count']} TCP "
                f"packets and {group['syn_count']} SYN packets"
            )
        elif group["sensitive_hits"] >= 45:
            threat = "Brute Force"
            confidence = min(0.76 + group["sensitive_hits"] / 180, 0.95)
            basis = (
                f"PCAP behavior: repeated sensitive-service attempts "
                f"observed {group['sensitive_hits']} SYN packets"
            )
        elif group["icmp_count"] >= 250:
            threat = "DoS"
            confidence = min(0.78 + group["icmp_count"] / 1000, 0.98)
            basis = (
                f"PCAP behavior: ICMP flood with {group['icmp_count']} packets"
            )
        elif group["udp_count"] >= 700:
            threat = "DDoS"
            confidence = min(0.78 + group["udp_count"] / 1600, 0.98)
            basis = (
                f"PCAP behavior: UDP flood with {group['udp_count']} packets"
            )

        results.append(
            {
                "source_ip": group["source_ip"],
                "destination_ip": group["destination_ip"],
                "protocol": "/".join(sorted(group["protocols"])),
                "source_port": group["last_source_port"],
                "destination_port": group["last_destination_port"],
                "packet_count": group["packet_count"],
                "byte_count": group["byte_count"],
                "threat": threat,
                "severity": _severity(confidence),
                "confidence": round(float(confidence), 4),
                "engine": "PCAP-BEHAVIOR",
                "basis": basis,
                "explainability": []
            }
        )

    return results


def replay_pcap(path, model, normalize_threat, explain_prediction):
    from scapy.all import ICMP, IP, TCP, UDP, rdpcap

    flows.clear()
    packets = rdpcap(path)
    results = []
    packet_groups = {}

    for packet in packets:
        if IP not in packet:
            continue

        protocol = "OTHER"
        src_port = 0
        dst_port = 0
        flags = None

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"

        _add_packet_observation(
            packet_groups,
            packet[IP].src,
            packet[IP].dst,
            protocol,
            src_port,
            dst_port,
            len(packet),
            flags
        )

        update_flow(
            packet[IP].src,
            packet[IP].dst,
            src_port,
            dst_port,
            protocol,
            len(packet),
            flags
        )

    results.extend(_behavior_results(packet_groups))

    for flow in list(flows.values())[:200]:
        finalized = finalize_flow(flow)
        features = extract_features(finalized)
        prediction = model.predict(__import__("pandas").DataFrame([features]))[0]
        confidence = model.predict_proba(__import__("pandas").DataFrame([features])).max(axis=1)[0]
        threat = normalize_threat(prediction)

        results.append(
            {
                "source_ip": finalized.get("src_ip"),
                "destination_ip": finalized.get("dst_ip"),
                "protocol": finalized.get("protocol"),
                "source_port": finalized.get("src_port"),
                "destination_port": finalized.get("dst_port"),
                "packet_count": finalized.get("packet_count"),
                "byte_count": finalized.get("byte_count"),
                "threat": threat,
                "severity": _severity(float(confidence)),
                "confidence": round(float(confidence), 4),
                "engine": "PCAP-ML",
                "basis": (
                    f"PCAP ML flow classification: {finalized.get('protocol')} "
                    f"{finalized.get('src_ip')}:{finalized.get('src_port')} -> "
                    f"{finalized.get('dst_ip')}:{finalized.get('dst_port')} "
                    f"with {finalized.get('packet_count')} packets and "
                    f"{finalized.get('byte_count')} bytes"
                ),
                "explainability": explain_prediction(model, features)
            }
        )

    flows.clear()
    return results
