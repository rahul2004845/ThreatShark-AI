from collections import defaultdict

connection_count = defaultdict(int)

def detect(ip):

    connection_count[ip] += 1

    if connection_count[ip] > 100:

        print(
            f"[ALERT] Possible Scan/DDoS: {ip}"
        )