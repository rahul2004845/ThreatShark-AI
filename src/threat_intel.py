import ipaddress


def enrich_ip(ip):
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return {
            "ip": ip,
            "scope": "invalid",
            "asn": "N/A",
            "country": "N/A",
            "reputation": "unknown",
            "summary": "Invalid IP address"
        }

    if parsed.is_private:
        scope = "private"
        reputation = "internal"
        summary = "Private RFC1918/local network address"
    elif parsed.is_loopback:
        scope = "loopback"
        reputation = "trusted"
        summary = "Loopback address"
    elif parsed.is_reserved:
        scope = "reserved"
        reputation = "reserved"
        summary = "Reserved/documentation address"
    elif parsed.is_multicast:
        scope = "multicast"
        reputation = "infrastructure"
        summary = "Multicast address"
    else:
        scope = "public"
        reputation = "unknown-public"
        summary = "Public IP; connect external reputation API for live scoring"

    return {
        "ip": ip,
        "scope": scope,
        "asn": "offline",
        "country": "offline",
        "reputation": reputation,
        "summary": summary
    }
