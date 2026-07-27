# ThreatShark Production Readiness Notes

## What Was Improved

- Domain logs now filter noisy local discovery traffic by default.
- Local service discovery domains such as `.local`, `in-addr.arpa`, and multicast DNS traffic are classified as diagnostics instead of normal domain activity.
- The dashboard includes a Production Readiness panel.
- The API exposes `/production-readiness` for implemented controls, limitations, and recommended hardening.
- Optional PostgreSQL alert mirroring is available through `DATABASE_URL`.
- Optional Elasticsearch alert indexing is available through `ELASTICSEARCH_URL`.
- RBAC login supports admin, analyst, and viewer roles.
- Distributed sensors can register and send heartbeat data.
- MaxMind GeoLite2 City and ASN databases can be used through `GEOIP_DB_PATH` and `GEOIP_ASN_DB_PATH`.
- Docker Compose can launch the app with PostgreSQL and Elasticsearch.

## Why `_uscans._tcp.local` Was Showing

`_uscans._tcp.local 192.168.1.10 -> 224.0.0.251` is multicast DNS / local service discovery traffic. It is common on Windows networks and is usually not a website visit or security threat.

It now gets classified as:

```text
Diagnostics / local_discovery
```

Main Logs and Domain Monitoring hide this by default. Enable the **Local discovery** toggle in Logs if you intentionally want to inspect it.

## Important Current Limitations

- SQLite is still the local fallback and should not be the only enterprise database.
- RBAC is local; enterprise SSO/OIDC/SAML is not yet implemented.
- Distributed sensor heartbeat exists, but remote policy/config deployment is basic.
- HTTPS payloads are encrypted, so the project can only see DNS, HTTP Host, and visible TLS SNI.
- GeoIP/ASN enrichment requires downloaded MaxMind MMDB files.
- Windows Firewall blocking requires Administrator privileges.
- Model retraining is manual.

## Production-Level Next Steps

- Keep PostgreSQL/Elasticsearch enabled in production and add retention policies.
- Add Redis/RabbitMQ for async detection and SOAR workers.
- Add enterprise SSO and stronger password/session policy.
- Add remote sensor configuration and signed sensor enrollment.
- Add a commercial reputation provider on top of GeoIP/ASN.
- Run the firewall response component as a privileged Windows service.
- Add model versioning, validation, and rollback.

## Placement Explanation

Use this wording:

> ThreatShark is currently a strong lab-grade SOC/SOAR prototype. It demonstrates live packet capture, AI-based detection, behavior rules, MITRE mapping, domain monitoring, firewall response, analyst workflow, and reporting. The roadmap documents how it can be evolved into a production-grade distributed SOC platform using PostgreSQL, Elasticsearch, Docker, RBAC, and dedicated sensor agents.
