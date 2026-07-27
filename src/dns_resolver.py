import ipaddress
import socket
from functools import lru_cache


@lru_cache(maxsize=2048)
def reverse_dns(ip):
    try:
        parsed = ipaddress.ip_address(str(ip))
    except ValueError:
        return ""

    if (
        parsed.is_unspecified
        or parsed.is_multicast
        or parsed.is_loopback
        or str(ip) == "255.255.255.255"
    ):
        return ""

    try:
        hostname, _, _ = socket.gethostbyaddr(str(ip))
        return hostname.rstrip(".")
    except (socket.herror, socket.gaierror, OSError):
        return ""
