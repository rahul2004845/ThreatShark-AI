import json
import os
import ipaddress
from collections import Counter
from datetime import datetime, timezone

from config import DATA_DIR


DOMAIN_ACTIVITY_PATH = os.path.join(DATA_DIR, "domain_activity.json")
MAX_EVENTS = 500
NOISY_SUFFIXES = (
    ".local",
    ".in-addr.arpa",
    ".ip6.arpa",
)
NOISY_PREFIXES = (
    "_",
)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _normalize_domain(domain):
    value = str(domain or "").strip().strip(".").lower()

    if not value or " " in value or len(value) > 253:
        return ""

    return value


def _is_multicast_or_broadcast(ip):
    try:
        parsed = ipaddress.ip_address(str(ip))
    except ValueError:
        return False

    return (
        parsed.is_multicast
        or str(ip) == "255.255.255.255"
        or str(ip).endswith(".255")
    )


def classify_domain(domain, destination_ip=""):
    value = _normalize_domain(domain)

    if not value:
        return "invalid"

    if (
        value.startswith(NOISY_PREFIXES)
        or value.endswith(NOISY_SUFFIXES)
        or _is_multicast_or_broadcast(destination_ip)
    ):
        return "local_discovery"

    if value.endswith((".test", ".invalid", ".localhost")):
        return "lab"

    return "internet_domain"


def is_noisy_domain_event(event):
    return event.get("category") in {"local_discovery", "invalid"}


def load_domain_events(limit=200, include_noise=False):
    if not os.path.exists(DOMAIN_ACTIVITY_PATH):
        return []

    try:
        with open(DOMAIN_ACTIVITY_PATH, "r") as f:
            events = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []

    normalized = []

    for event in events:
        item = dict(event)
        item["category"] = item.get("category") or classify_domain(
            item.get("domain", ""),
            item.get("destination_ip", "")
        )
        item["noise"] = bool(item.get("noise", is_noisy_domain_event(item)))
        normalized.append(item)

    if not include_noise:
        normalized = [
            event
            for event in normalized
            if not is_noisy_domain_event(event)
        ]

    return list(reversed(normalized[-int(limit):]))


def save_domain_events(events):
    os.makedirs(DATA_DIR, exist_ok=True)

    with open(DOMAIN_ACTIVITY_PATH, "w") as f:
        json.dump(events[-MAX_EVENTS:], f, indent=4)


def record_domain(domain, source_ip, destination_ip, protocol, evidence):
    clean_domain = _normalize_domain(domain)

    if not clean_domain:
        return None

    events = list(reversed(load_domain_events(limit=MAX_EVENTS)))

    event = {
        "timestamp": _now(),
        "domain": clean_domain,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "evidence": evidence,
        "category": classify_domain(clean_domain, destination_ip)
    }
    event["noise"] = is_noisy_domain_event(event)

    events.append(event)
    save_domain_events(events)

    return event


def domain_summary(limit=10, include_noise=False):
    events = load_domain_events(limit=MAX_EVENTS, include_noise=include_noise)
    counts = Counter(event["domain"] for event in events)

    return [
        {
            "domain": domain,
            "count": count
        }
        for domain, count in counts.most_common(limit)
    ]
