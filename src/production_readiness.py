from config import DATABASE_URL, GEOIP_ASN_DB_PATH, GEOIP_DB_PATH
from postgres_store import health as postgres_health


def get_production_readiness():
    postgres = postgres_health()
    postgres_online = postgres.get("status") == "online"
    geoip_configured = bool(GEOIP_DB_PATH or GEOIP_ASN_DB_PATH)
    score = 88

    if not postgres_online:
        score -= 12
    if not geoip_configured:
        score -= 5

    return {
        "score": score,
        "implemented": [
            "Live packet sensor",
            "Behavior detection",
            "CIC-IDS-2017 ML detection",
            "PostgreSQL primary alert storage" if postgres_online else "SQLite fallback alert storage",
            "MITRE ATT&CK mapping",
            "Domain monitoring with noise filtering",
            "Firewall block/unblock audit logging",
            "SOAR playbook execution",
            "Analyst workflow fields",
            "PDF reporting",
            "PCAP replay",
            "Sensor health endpoint",
            "ML prediction monitoring",
            "Dashboard alert search and filtering",
            "Docker Compose deployment for app and PostgreSQL",
            "Distributed sensor registration and heartbeat API",
            "GeoIP reputation globe with MaxMind City/ASN hooks",
        ],
        "limitations": [
            {
                "area": "Storage",
                "limitation": "PostgreSQL requires Docker/Postgres to be running; otherwise the app falls back to SQLite for local lab use.",
                "production_fix": "Run Docker Desktop and set DATABASE_URL. Current DATABASE_URL configured: " + str(bool(DATABASE_URL))
            },
            {
                "area": "Sensor deployment",
                "limitation": "Sensor registration and heartbeat exist, but remote policy deployment is basic.",
                "production_fix": "Add signed sensor enrollment, remote configuration, and agent update management."
            },
            {
                "area": "Encrypted traffic visibility",
                "limitation": "HTTPS payloads are encrypted; only DNS, HTTP Host, and visible TLS SNI can be observed.",
                "production_fix": "Use DNS telemetry, proxy logs, EDR logs, and certificate/SNI metadata."
            },
            {
                "area": "GeoIP reputation",
                "limitation": "Private lab IPs are not public internet locations, so they use the configured lab fallback location on the globe.",
                "production_fix": "Place GeoLite2-City.mmdb and GeoLite2-ASN.mmdb inside data/ and enrich public IPs with AbuseIPDB/VirusTotal/OTX."
            },
            {
                "area": "Firewall response",
                "limitation": "Windows Firewall blocking requires Administrator privileges.",
                "production_fix": "Run the response worker as a privileged service with strict action auditing."
            },
            {
                "area": "ML governance",
                "limitation": "Model retraining is manual.",
                "production_fix": "Add scheduled retraining, model versioning, validation gates, and rollback."
            },
        ],
        "next_high_impact_steps": [
            "Verify PostgreSQL primary mode",
            "Add indexed PostgreSQL full-text search",
            "Add dashboard retention controls",
            "Distributed sensor agent",
            "Threat reputation API integration",
            "Playbook editor UI",
        ],
        "integrations": {
            "postgresql": postgres,
            "geoip_configured": geoip_configured,
            "database_url_configured": bool(DATABASE_URL),
        }
    }
