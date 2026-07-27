# ThreatShark AI SOC Command Center

ThreatShark is a real-time Network Detection and Response demo platform. It captures live packets, builds bidirectional network flows, classifies suspicious traffic with a CIC-IDS-2017-trained machine learning model, applies sliding-window behavioral analytics, maps alerts to MITRE ATT&CK, stores cases in SQLite, and can block confirmed attacker IPs through Windows Firewall.

## Why This Is Industry Relevant

- Flow-based ML detection instead of static NSL-KDD-only toy prediction.
- Sliding-window behavioral detection for scan/flood patterns, not cumulative packet counters.
- SOC case workflow with status, notes, false-positive marking, CSV export, and persisted alert history.
- MITRE ATT&CK mapping for analyst-friendly explanation.
- Allowlist/blocklist controls to reduce false positives and support response.
- Windows Firewall auto-blocking for high/critical threats.
- Local-host suppression by default, so the workstation running the sensor is not falsely labeled as a botnet because of normal browser traffic.

## Enterprise Roadmap

See [Enterprise SOC/SOAR Integration Roadmap](docs/enterprise_soc_soar_roadmap.md) for planned SOAR playbooks, GeoIP/ASN enrichment, firewall audit logs, attack replay lab, incident correlation, sensor health monitoring, and AI model drift governance.

## Production Integrations

ThreatShark can now run in two modes:

```text
Local lab mode:
Flask + SQLite + local Scapy sensor

Production-style mode:
Flask + SQLite cache + PostgreSQL alert mirror + Elasticsearch alert index + RBAC login + distributed sensor heartbeat
```

Optional production features are controlled by environment variables:

```powershell
$env:AUTH_ENABLED="true"
$env:SECRET_KEY="change-this-secret"
$env:API_TOKEN="change-this-api-token"
$env:DATABASE_URL="postgresql://threatshark:threatshark@localhost:5432/threatshark"
$env:ELASTICSEARCH_URL="http://localhost:9200"
$env:SENSOR_SHARED_TOKEN="change-this-sensor-token"
$env:GEOIP_DB_PATH="C:\GeoIP\GeoLite2-City.mmdb"
$env:GEOIP_ASN_DB_PATH="C:\GeoIP\GeoLite2-ASN.mmdb"
```

Dashboard panels are available in the **Enterprise SOC/SOAR** tab for:

```text
Production integration health
RBAC login/session status
Registered distributed sensors
SOAR playbooks
AI monitoring
GeoIP/ASN enrichment
Firewall audit trail
```

## Detection Pipeline

```text
Live packets
    -> traffic statistics
    -> bidirectional flow builder
    -> ML flow classifier
    -> sliding-window behavior detector
    -> MITRE mapping
    -> SQLite alert store
    -> dashboard + optional firewall block
```

## Detection Engines

### ML Engine

The ML engine uses CIC-style flow features such as packet length statistics, forward/backward packet counts, byte counts, rates, TCP flag counts, destination port, and down/up ratio. It classifies traffic into families such as:

```text
Benign
PortScan
DDoS
DoS
Botnet
Web Attack
Brute Force
Infiltration
```

Training compares multiple tabular classifiers and saves the best model by validation macro F1 score:

```text
RandomForest
ExtraTrees
```

The selected model is saved to `models/threat_detector_rf.pkl` so the live detector, API, and dashboard continue to load the same configured model path.

### Behavior Engine

The behavior engine is not based on total lifetime packet count. It uses a 60-second sliding window and detects patterns such as:

```text
many unique destination ports + TCP SYNs -> PortScan
many unique destination IPs + TCP SYNs   -> horizontal scan
many sensitive-service attempts          -> Brute Force
ICMP/UDP/TCP SYN flood patterns          -> DoS/DDoS
```

By default, local-host rule/ML alerts are suppressed:

```powershell
$env:MONITOR_LOCAL_HOST="false"
```

Set it to `true` only if you intentionally want to monitor the sensor machine as a possible compromised endpoint.

## Run

Install dependencies:

```powershell
cd C:\Users\chsvr\Downloads\cybersecurity-threat-ai-main\cybersecurity-threat-ai-main
pip install -r requirements.txt
```

Train the model:

```powershell
python src\train.py
```

Run the SOC dashboard/API:

```powershell
python src\deploy.py
```

Open:

```text
http://127.0.0.1:5000
```

Run live capture in a second PowerShell as Administrator:

```powershell
cd C:\Users\chsvr\Downloads\cybersecurity-threat-ai-main\cybersecurity-threat-ai-main
python src\live_capture.py
```

Administrator mode is required for packet capture and firewall blocking.

## Docker Deployment

Run the production-style stack:

```powershell
copy .env.example .env
docker compose up --build
```

Then open:

```text
http://127.0.0.1:5000
```

Default RBAC login, unless changed in `.env`:

```text
username: admin
password: admin123
```

For real packet capture on Windows, keep running `python src\live_capture.py` as Administrator on the host because containers usually cannot access Npcap/Windows interfaces directly.

## Distributed Sensor Heartbeat

Run a remote or host sensor against a central dashboard:

```powershell
$env:DASHBOARD_BASE_URL="http://<dashboard-ip>:5000"
$env:SENSOR_ID="windows-lab-sensor-01"
$env:SENSOR_SHARED_TOKEN="change-this-sensor-token"
python src\live_capture.py
```

The sensor will register itself and appear under **Enterprise SOC/SOAR -> Distributed Sensors**.

## Auto-Blocking

Auto-blocking is enabled by default for `CRITICAL` and `HIGH` alerts:

```powershell
$env:AUTO_BLOCK_ENABLED="true"
$env:AUTO_BLOCK_SEVERITIES="CRITICAL,HIGH"
```

ThreatShark creates Windows Firewall rules:

```text
ThreatShark Block IN <ip>
ThreatShark Block OUT <ip>
```

It will not block:

```text
loopback IPs
the sensor host's own IP
allowlisted IPs
multicast/broadcast/invalid IPs
```

## Useful API Endpoints

```text
GET  /health
GET  /features
GET  /alerts
GET  /summary
GET  /model-metrics
GET  /export/alerts.csv
GET  /test-alert
GET  /soc/ip-lists
POST /soc/ip-lists
```

Allowlist a trusted host:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/soc/ip-lists -ContentType "application/json" -Body '{"ip":"192.168.1.9","list_type":"allow","reason":"trusted sensor host"}'
```

Block an attacker manually:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/soc/ip-lists -ContentType "application/json" -Body '{"ip":"203.0.113.10","list_type":"block","reason":"confirmed hostile source"}'
```

## Reset Old Demo Alerts

If your dashboard still shows old false-positive alerts from earlier rule logic, stop the server and delete:

```powershell
Remove-Item data\threatshark_soc.db
```

Then restart:

```powershell
python src\deploy.py
```

## Project Structure

```text
data/                    datasets and SQLite SOC database
models/                  trained model and model metrics
src/                     backend, ML, capture, storage, firewall response
static/                  dashboard JavaScript and CSS
templates/               SOC dashboard HTML
```
"# ThreatShark-AI" 
