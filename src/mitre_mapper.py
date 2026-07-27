MITRE = {
    "Benign": {
        "id": "N/A",
        "name": "Legitimate Activity"
    },
    "Normal Traffic": {
        "id": "N/A",
        "name": "Legitimate Activity"
    },
    "PortScan": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery"
    },
    "Port Scan": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery"
    },
    "DDoS": {
        "id": "T1498",
        "name": "Network Denial Of Service",
        "tactic": "Impact"
    },
    "DoS": {
        "id": "T1499",
        "name": "Endpoint Denial Of Service",
        "tactic": "Impact"
    },
    "DoS Attack": {
        "id": "T1498",
        "name": "Network Denial Of Service",
        "tactic": "Impact"
    },
    "Network Flood": {
        "id": "T1498",
        "name": "Network Denial Of Service",
        "tactic": "Impact"
    },
    "Bot": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control"
    },
    "Botnet": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control"
    },
    "Botnet Activity": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control"
    },
    "Web Attack": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access"
    },
    "Brute Force": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access"
    },
    "Infiltration": {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration"
    },
    "Blocklisted Source": {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactic": "Defense Evasion"
    }
}


def normalize_threat(label):
    value = str(label or "Benign").strip()
    upper_value = value.upper()

    if upper_value in {"BENIGN", "NORMAL", "NORMAL TRAFFIC"}:
        return "Benign"

    if "PORTSCAN" in upper_value or "PORT SCAN" in upper_value:
        return "PortScan"

    if "DDOS" in upper_value:
        return "DDoS"

    if "DOS" in upper_value:
        return "DoS"

    if "BOT" in upper_value:
        return "Botnet"

    if "WEB ATTACK" in upper_value:
        return "Web Attack"

    if "BRUTE FORCE" in upper_value or "PATATOR" in upper_value:
        return "Brute Force"

    if "INFILTRATION" in upper_value:
        return "Infiltration"

    return value


def get_mitre(threat):
    return MITRE.get(
        normalize_threat(threat),
        {
            "id": "Unknown",
            "name": "Unknown"
        }
    )
