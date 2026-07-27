import os

import requests

from app_logging import get_logger


logger = get_logger("notifier")


WEBHOOK_URL = os.getenv("THREATSHARK_WEBHOOK_URL", "")


def notify_alert(alert, message):
    if not WEBHOOK_URL:
        return {
            "sent": False,
            "reason": "No THREATSHARK_WEBHOOK_URL configured"
        }

    payload = {
        "text": message,
        "alert": {
            "id": alert.get("id"),
            "threat": alert.get("threat"),
            "severity": alert.get("severity"),
            "source_ip": alert.get("source_ip"),
            "destination_ip": alert.get("destination_ip"),
            "mitre": alert.get("mitre") or {
                "id": alert.get("mitre_id", ""),
                "name": alert.get("mitre_name", "")
            },
        }
    }

    try:
        response = requests.post(WEBHOOK_URL, json=payload, timeout=5)
        response.raise_for_status()
        return {
            "sent": True,
            "status_code": response.status_code
        }
    except Exception as exc:
        logger.error(f"Notification failed: {exc}")
        return {
            "sent": False,
            "reason": str(exc)
        }
