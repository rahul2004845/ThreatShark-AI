import json
import os
from datetime import datetime, timezone

from config import DATA_DIR


CAPTURE_CONFIG_PATH = os.path.join(DATA_DIR, "capture_config.json")
CAPTURE_STATUS_PATH = os.path.join(DATA_DIR, "capture_status.json")


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def load_capture_config():
    if not os.path.exists(CAPTURE_CONFIG_PATH):
        return {
            "interface": ""
        }

    with open(CAPTURE_CONFIG_PATH, "r") as f:
        return json.load(f)


def save_capture_config(interface):
    data = {
        "interface": interface or ""
    }

    with open(CAPTURE_CONFIG_PATH, "w") as f:
        json.dump(data, f, indent=4)

    return data


def load_capture_status():
    if not os.path.exists(CAPTURE_STATUS_PATH):
        return {
            "running": False,
            "interface": "",
            "packet_count": 0,
            "last_packet_time": "",
            "updated_at": "",
            "debug": {
                "last_source_ip": "",
                "last_destination_ip": "",
                "last_protocol": "",
                "last_destination_port": 0,
                "syn_count": 0,
                "unique_ports_seen": 0,
                "reason": "No packets analyzed yet"
            }
        }

    with open(CAPTURE_STATUS_PATH, "r") as f:
        return json.load(f)


def save_capture_status(status):
    status["updated_at"] = now_utc()

    with open(CAPTURE_STATUS_PATH, "w") as f:
        json.dump(status, f, indent=4)

    return status
