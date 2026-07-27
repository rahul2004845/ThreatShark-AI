from config import ELASTICSEARCH_URL


def enabled():
    return bool(ELASTICSEARCH_URL)


def _client():
    from elasticsearch import Elasticsearch
    return Elasticsearch(ELASTICSEARCH_URL)


def ensure_index():
    if not enabled():
        return False

    client = _client()
    index_name = "threatshark-alerts"

    if client.indices.exists(index=index_name):
        return True

    client.indices.create(
        index=index_name,
        mappings={
            "properties": {
                "timestamp": {"type": "date"},
                "threat": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "engine": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "destination_ip": {"type": "ip", "ignore_malformed": True},
                "protocol": {"type": "keyword"},
                "source_port": {"type": "integer"},
                "destination_port": {"type": "integer"},
                "mitre_id": {"type": "keyword"},
                "geo_location": {"type": "geo_point"},
                "geo_country": {"type": "keyword"},
                "geo_city": {"type": "keyword"},
                "reputation_score": {"type": "integer"},
                "basis": {"type": "text"}
            }
        }
    )

    return True


def build_document(alert):
    geoip = alert.get("geoip") or {}
    document = dict(alert)

    latitude = geoip.get("latitude")
    longitude = geoip.get("longitude")

    if latitude is not None and longitude is not None:
        document["geo_location"] = {
            "lat": float(latitude),
            "lon": float(longitude)
        }

    document["geo_country"] = geoip.get("country", "Unknown")
    document["geo_city"] = geoip.get("city", "Unknown")
    document["reputation_score"] = int(geoip.get("reputation_score", 0) or 0)

    return document


def index_alert(alert):
    if not enabled():
        return {
            "enabled": False,
            "indexed": False
        }

    ensure_index()
    client = _client()
    client.index(
        index="threatshark-alerts",
        id=alert.get("id"),
        document=build_document(alert)
    )

    return {
        "enabled": True,
        "indexed": True
    }


def search_alerts(query="", limit=50):
    if not enabled():
        return {
            "enabled": False,
            "hits": []
        }

    ensure_index()
    client = _client()
    body = {
        "size": int(limit),
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "multi_match": {
                "query": query,
                "fields": [
                    "threat",
                    "severity",
                    "source_ip",
                    "destination_ip",
                    "geo_country",
                    "geo_city",
                    "basis",
                    "mitre_id"
                ]
            }
        } if query else {"match_all": {}}
    }

    result = client.search(index="threatshark-alerts", body=body)

    return {
        "enabled": True,
        "hits": [
            hit.get("_source", {})
            for hit in result.get("hits", {}).get("hits", [])
        ]
    }


def health():
    if not enabled():
        return {
            "enabled": False,
            "status": "not_configured"
        }

    try:
        ensure_index()
        ok = bool(_client().ping())
        return {
            "enabled": True,
            "status": "online" if ok else "unreachable"
        }
    except Exception as exc:
        return {
            "enabled": True,
            "status": "error",
            "error": str(exc)
        }
