from datetime import datetime, timezone


SCENARIOS = {
    "portscan": {
        "source_ip": "10.10.20.50",
        "destination_ip": "192.168.1.20",
        "protocol": "TCP",
        "source_port": 51515,
        "destination_port": 22,
        "packet_count": 82,
        "byte_count": 6120,
        "threat": "PortScan",
        "severity": "HIGH",
        "confidence": "94%",
        "engine": "SIMULATION",
        "basis": "Safe simulation: many unique destination ports scanned in 60 seconds"
    },
    "ddos": {
        "source_ip": "10.10.20.60",
        "destination_ip": "192.168.1.20",
        "protocol": "UDP",
        "source_port": 40404,
        "destination_port": 53,
        "packet_count": 1800,
        "byte_count": 944000,
        "threat": "DDoS",
        "severity": "CRITICAL",
        "confidence": "98%",
        "engine": "SIMULATION",
        "basis": "Safe simulation: high-rate UDP flood pattern"
    },
    "bruteforce": {
        "source_ip": "10.10.20.70",
        "destination_ip": "192.168.1.20",
        "protocol": "TCP",
        "source_port": 53001,
        "destination_port": 22,
        "packet_count": 65,
        "byte_count": 39000,
        "threat": "Brute Force",
        "severity": "HIGH",
        "confidence": "91%",
        "engine": "SIMULATION",
        "basis": "Safe simulation: repeated SSH authentication attempt pattern"
    }
}


def build_simulated_alert(scenario):
    alert = SCENARIOS.get(
        str(scenario or "").lower(),
        SCENARIOS["portscan"]
    ).copy()
    alert["timestamp"] = datetime.now(timezone.utc).isoformat()
    return alert
