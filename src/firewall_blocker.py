import ipaddress
import os
import socket
import subprocess

from app_logging import get_logger
from config import AUTO_BLOCK_ENABLED, AUTO_BLOCK_SEVERITIES
from enterprise_store import record_firewall_audit
from soc_controls import get_ip_status, upsert_ip


logger = get_logger("firewall_blocker")


def is_running_as_admin():
    if os.name != "nt":
        return True

    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception as exc:
        logger.warning(f"Could not check administrator status: {exc}")
        return False


def get_local_ips():
    ips = {
        "127.0.0.1",
        "::1",
        "0.0.0.0"
    }

    try:
        hostname = socket.gethostname()
        ips.add(socket.gethostbyname(hostname))

        for item in socket.getaddrinfo(hostname, None):
            ips.add(item[4][0])

    except Exception as exc:
        logger.warning(f"Could not enumerate local IPs: {exc}")

    return ips


def is_blockable_ip(ip):
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False, "Invalid IP address"

    if ip in get_local_ips():
        return False, "Source IP is this host"

    if parsed.is_loopback:
        return False, "Loopback IP is never blocked"

    if parsed.is_multicast:
        return False, "Multicast IP is never blocked"

    if parsed.is_unspecified:
        return False, "Unspecified IP is never blocked"

    if ip == "255.255.255.255":
        return False, "Broadcast IP is never blocked"

    if get_ip_status(ip) == "allow":
        return False, "Source IP is allowlisted"

    return True, "OK"


def run_netsh(rule_name, ip, direction):
    subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={rule_name}",
        ],
        capture_output=True,
        text=True,
        check=False
    )

    result = subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            f"dir={direction}",
            "action=block",
            f"remoteip={ip}",
            "enable=yes",
        ],
        capture_output=True,
        text=True,
        check=False
    )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or result.stdout.strip()
            or "netsh failed"
        )


def block_ip(ip, threat, severity):
    if not AUTO_BLOCK_ENABLED:
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "skipped",
            rule_triggered=threat,
            error="Auto-block is disabled"
        )
        return False, "Auto-block is disabled"

    if not is_running_as_admin():
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "failed",
            rule_triggered=threat,
            error="Administrator privileges required"
        )
        return (
            False,
            "Windows Firewall block requires Administrator. "
            "Restart PowerShell as Administrator and run python src\\live_capture.py"
        )

    if str(severity).upper() not in AUTO_BLOCK_SEVERITIES:
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "skipped",
            rule_triggered=threat,
            error=f"Severity {severity} is not configured for auto-block"
        )
        return False, f"Severity {severity} is not configured for auto-block"

    allowed, reason = is_blockable_ip(ip)

    if not allowed:
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "skipped",
            rule_triggered=threat,
            error=reason
        )
        return False, reason

    try:
        inbound_rule = f"ThreatShark Block IN {ip}"
        outbound_rule = f"ThreatShark Block OUT {ip}"

        run_netsh(inbound_rule, ip, "in")
        run_netsh(outbound_rule, ip, "out")

        upsert_ip(
            ip,
            "block",
            f"Auto-blocked after {severity} {threat} alert"
        )

        logger.info(f"Blocked IP {ip} for {severity} {threat}")
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "success",
            rule_triggered=threat
        )

        return True, "Windows Firewall block rule created"

    except Exception as exc:
        logger.error(f"Failed to block IP {ip}: {exc}")
        record_firewall_audit(
            "BLOCK",
            ip,
            f"{severity} {threat}",
            "failed",
            rule_triggered=threat,
            error=str(exc)
        )
        return False, f"Firewall block failed: {exc}"


def unblock_ip(ip):
    if not is_running_as_admin():
        record_firewall_audit(
            "UNBLOCK",
            ip,
            "Manual unblock",
            "failed",
            error="Administrator privileges required"
        )
        return [
            "Unblock requires Administrator. Restart PowerShell as Administrator."
        ]

    removed = []

    for direction in ["IN", "OUT"]:
        rule_name = f"ThreatShark Block {direction} {ip}"

        result = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={rule_name}",
            ],
            capture_output=True,
            text=True,
            check=False
        )

        if result.returncode == 0:
            removed.append(rule_name)

    record_firewall_audit(
        "UNBLOCK",
        ip,
        "Manual unblock",
        "success" if removed else "no_rules_removed",
        rule_triggered=", ".join(removed)
    )

    return removed
