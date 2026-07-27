import ipaddress
import os

from config import (
    GEOIP_ASN_DB_PATH,
    GEOIP_DB_PATH,
    GEOIP_FALLBACK_LABEL,
    GEOIP_FALLBACK_LATITUDE,
    GEOIP_FALLBACK_LONGITUDE,
)


def reputation_for(ip_scope, country="Unknown", provider="Unknown"):
    suspicious_providers = ("hosting", "cloud", "vps", "data center", "datacenter")
    provider_text = str(provider or "").lower()

    if ip_scope in {"private", "loopback"}:
        return {
            "reputation": "Internal Lab",
            "reputation_score": 20,
            "risk_level": "LOW"
        }

    if ip_scope in {"multicast", "reserved"}:
        return {
            "reputation": "Infrastructure",
            "reputation_score": 10,
            "risk_level": "LOW"
        }

    if any(term in provider_text for term in suspicious_providers):
        return {
            "reputation": "Public hosting provider",
            "reputation_score": 75,
            "risk_level": "HIGH"
        }

    if country and country != "Unknown":
        return {
            "reputation": "Public IP context available",
            "reputation_score": 55,
            "risk_level": "MEDIUM"
        }

    return {
        "reputation": "Needs external reputation lookup",
        "reputation_score": 50,
        "risk_level": "MEDIUM"
    }


def lookup_city(ip):
    if not GEOIP_DB_PATH or not os.path.exists(GEOIP_DB_PATH):
        return {}

    import geoip2.database

    with geoip2.database.Reader(GEOIP_DB_PATH) as reader:
        response = reader.city(str(ip))

    return {
        "country": response.country.name or "Unknown",
        "city": response.city.name or "Unknown",
        "latitude": response.location.latitude,
        "longitude": response.location.longitude,
        "organization": response.traits.organization or "Unknown",
        "geoip_source": "GeoLite2 City"
    }


def lookup_asn(ip):
    if not GEOIP_ASN_DB_PATH or not os.path.exists(GEOIP_ASN_DB_PATH):
        return {}

    import geoip2.database

    with geoip2.database.Reader(GEOIP_ASN_DB_PATH) as reader:
        response = reader.asn(str(ip))

    return {
        "asn": f"AS{response.autonomous_system_number}",
        "provider": response.autonomous_system_organization or "Unknown",
        "asn_source": "GeoLite2 ASN"
    }


def enrich_geoip(ip):
    try:
        parsed = ipaddress.ip_address(str(ip))
    except ValueError:
        return {
            "ip": ip,
            "scope": "invalid",
            "country": "Unknown",
            "city": "Unknown",
            "asn": "Unknown",
            "provider": "Unknown",
            "organization": "Unknown",
            "reputation": "Unknown",
        }

    if parsed.is_global:
        try:
            city = lookup_city(str(ip))
            asn = lookup_asn(str(ip))

            if city or asn:
                reputation = reputation_for(
                    "public",
                    city.get("country", "Unknown"),
                    asn.get("provider", "Unknown")
                )

                return {
                    "ip": str(ip),
                    "scope": "public",
                    "country": city.get("country", "Unknown"),
                    "city": city.get("city", "Unknown"),
                    "latitude": city.get("latitude"),
                    "longitude": city.get("longitude"),
                    "asn": asn.get("asn", "Unknown"),
                    "provider": asn.get("provider", "Unknown"),
                    "organization": city.get("organization", "Unknown"),
                    **reputation,
                    "geoip_source": city.get("geoip_source", "not_configured"),
                    "asn_source": asn.get("asn_source", "not_configured")
                }
        except Exception:
            pass

    if parsed.is_private:
        scope = "private"
        scope = "private"
    elif parsed.is_loopback:
        scope = "loopback"
    elif parsed.is_multicast:
        scope = "multicast"
    elif parsed.is_reserved:
        scope = "reserved"
    else:
        scope = "public"

    reputation = reputation_for(scope)
    is_internal_map_point = scope in {"private", "loopback"}

    return {
        "ip": str(ip),
        "scope": scope,
        "country": "Private/Internal" if scope == "private" else "Unknown",
        "city": GEOIP_FALLBACK_LABEL if is_internal_map_point else "Unknown",
        "latitude": GEOIP_FALLBACK_LATITUDE if is_internal_map_point else None,
        "longitude": GEOIP_FALLBACK_LONGITUDE if is_internal_map_point else None,
        "asn": "Private ASN" if scope == "private" else "Unknown",
        "provider": "Local Network" if scope == "private" else "Unknown",
        "organization": "Internal Asset" if scope == "private" else "Unknown",
        **reputation,
        "geoip_source": "fallback_lab_location" if is_internal_map_point else "not_configured",
        "asn_source": "not_configured"
    }
