import json
import os

from config import DATA_DIR
from enterprise_store import record_playbook_run
from geoip_enrichment import enrich_geoip
from notifier import notify_alert


PLAYBOOK_PATH = os.path.join(DATA_DIR, "soar_playbooks.json")

DEFAULT_PLAYBOOKS = [
    {
        "name": "High Severity Threat Response",
        "enabled": True,
        "severity": ["CRITICAL", "HIGH"],
        "actions": [
            "enrich_ip",
            "create_incident",
            "notify_analyst",
            "mark_playbook_run"
        ]
    }
]


def load_playbooks():
    if not os.path.exists(PLAYBOOK_PATH):
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(PLAYBOOK_PATH, "w") as f:
            json.dump(DEFAULT_PLAYBOOKS, f, indent=4)
        return DEFAULT_PLAYBOOKS

    try:
        with open(PLAYBOOK_PATH, "r") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return DEFAULT_PLAYBOOKS


def matching_playbooks(alert):
    severity = str(alert.get("severity", "")).upper()
    return [
        playbook
        for playbook in load_playbooks()
        if playbook.get("enabled") and severity in playbook.get("severity", [])
    ]


def run_playbooks(alert):
    runs = []

    for playbook in matching_playbooks(alert):
        actions = []

        if "enrich_ip" in playbook["actions"]:
            actions.append(
                {
                    "action": "enrich_ip",
                    "result": enrich_geoip(alert.get("source_ip", ""))
                }
            )

        if "create_incident" in playbook["actions"]:
            actions.append(
                {
                    "action": "create_incident",
                    "result": alert.get(
                        "incident_id",
                        f"{alert.get('source_ip')}::{alert.get('threat')}"
                    )
                }
            )

        if "notify_analyst" in playbook["actions"]:
            notification = notify_alert(
                alert,
                (
                    f"{alert.get('severity')} {alert.get('threat')} "
                    f"from {alert.get('source_ip')}"
                )
            )
            actions.append(
                {
                    "action": "notify_analyst",
                    "result": notification
                }
            )

        record_playbook_run(
            playbook["name"],
            alert.get("id", 0),
            alert.get("source_ip", ""),
            alert.get("threat", ""),
            "completed",
            actions
        )

        runs.append(
            {
                "playbook": playbook["name"],
                "status": "completed",
                "actions": actions
            }
        )

    return runs
