ATTACK_LAB = [
    {
        "name": "Port Scan",
        "command": "sudo nmap -sS -p 1-1000 -T3 -Pn <WINDOWS_IP>",
        "description": "Safe SYN scan against your own Windows lab host.",
        "expected_detection": "PortScan",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
    },
    {
        "name": "ICMP Flood Pattern",
        "command": "ping -f <WINDOWS_IP>",
        "description": "High-rate ICMP traffic in a controlled lab.",
        "expected_detection": "DoS",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial Of Service",
    },
    {
        "name": "SSH Brute Force Pattern",
        "command": "hydra -l test -P small_wordlist.txt ssh://<WINDOWS_IP>",
        "description": "Only run against a lab SSH service you own.",
        "expected_detection": "Brute Force",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
    },
    {
        "name": "HTTP Flood Pattern",
        "command": "ab -n 500 -c 20 http://<WINDOWS_IP>/",
        "description": "Controlled HTTP request burst against a local test server.",
        "expected_detection": "DoS / Web Attack",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial Of Service",
    },
    {
        "name": "DNS Tunneling Indicator",
        "command": "Generate many long random subdomain DNS queries to a lab DNS server.",
        "description": "Detects abnormal DNS domain patterns for future enhancement.",
        "expected_detection": "Suspicious DNS",
        "mitre_id": "T1071.004",
        "mitre_name": "DNS",
    },
    {
        "name": "Reverse Shell Indicator",
        "command": "Use only a benign lab callback simulator, never a real unauthorized shell.",
        "description": "Future detector for suspicious long-lived outbound connections.",
        "expected_detection": "Command and Control",
        "mitre_id": "T1071",
        "mitre_name": "Application Layer Protocol",
    },
]


def get_attack_lab():
    return ATTACK_LAB
