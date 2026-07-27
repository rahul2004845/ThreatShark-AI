# ThreatShark Enterprise SOC/SOAR Integration Roadmap

## Project Positioning

ThreatShark is an AI-assisted SOC monitoring platform that captures live network traffic, detects threats using behavioral rules and machine learning, maps alerts to MITRE ATT&CK, monitors domains, records firewall response activity, supports PCAP replay, and generates SOC reports.

The next stage is to evolve ThreatShark from a monitoring dashboard into an enterprise-style SOC/SOAR platform inspired by Microsoft Sentinel, Splunk Enterprise Security, IBM QRadar, Elastic Security, and Cortex XSOAR.

## Current Capabilities

- Live packet capture with Scapy/Npcap
- Flow construction and feature extraction
- Behavioral detections for scans and flood patterns
- ML-based threat classification
- Alert dashboard with severity, confidence, source, destination, protocol, and ports
- MITRE ATT&CK mapping
- Domain monitoring from DNS, HTTP Host, and TLS SNI
- SQLite alert persistence
- PCAP replay analysis
- Windows Firewall block/unblock response
- Analyst workflow: acknowledge, investigate, resolve, false positive
- PDF report export

## Current Gap Analysis

ThreatShark already demonstrates SOC monitoring and response concepts, but enterprise SOC/SOAR tools require deeper automation, enrichment, correlation, operational telemetry, auditability, and model governance.

Key gaps:

- No configurable SOAR playbook engine
- No GeoIP or ASN enrichment
- Limited firewall audit trail
- Limited safe attack replay catalog
- Basic incident grouping
- Limited sensor health metrics
- Limited ML prediction monitoring
- No notification integrations
- No role-based analyst workflow

## Target Architecture

```text
Network Sensor
    |
    v
Packet Capture + Flow Builder
    |
    v
Detection Engines
    |-- Behavioral Rules
    |-- ML Classifier
    |-- PCAP Replay Analyzer
    |-- IOC / Blocklist Matching
    |
    v
Alert Normalization
    |
    v
Enrichment Layer
    |-- MITRE ATT&CK
    |-- GeoIP / ASN
    |-- Threat Intelligence
    |-- Domain Intelligence
    |
    v
Incident Correlation
    |
    v
SOAR Playbooks
    |-- Block IP
    |-- Notify Analyst
    |-- Create Incident
    |-- Generate Report
    |
    v
SOC Dashboard + Reports + Audit Logs
```

## 1. SOAR Integration and Playbook Automation

### Objective

Introduce Security Orchestration, Automation, and Response capabilities to automate repeatable incident response workflows.

### Features

- Automated playbooks
- Auto-block malicious IP addresses
- Auto-create incidents from high-severity alerts
- Auto-notify analysts via Email, Slack, or Microsoft Teams
- Auto-enrich indicators with threat intelligence
- Auto-update incident status after response action

### Example Playbook

```text
Threat Detected
    |
    v
Enrich IP and Domain
    |
    v
Check Reputation Score
    |
    v
Generate Incident
    |
    v
Block IP via Firewall
    |
    v
Notify SOC Team
    |
    v
Update Incident Status
```

### Implementation Plan

- Add `playbooks` table in SQLite
- Add `playbook_runs` audit table
- Create playbook executor module
- Add playbook trigger conditions:
  - severity
  - threat type
  - MITRE technique
  - source IP reputation
- Add actions:
  - block IP
  - create incident
  - send webhook
  - add analyst note
  - generate report

### Benefits

- Faster response time
- Reduced analyst workload
- Consistent response process
- Better SOC efficiency

## 2. GeoIP and ASN Enrichment

### Objective

Provide context for public IP addresses involved in alerts and logs.

### Features

For every public IP:

- Country
- City
- Latitude and longitude
- ASN number
- ISP provider
- Organization name
- Reputation score

### Example

```text
IP: 185.xxx.xxx.xxx
Country: Russia
ASN: AS12345
Provider: Example ISP
Reputation: High Risk
```

### Implementation Plan

- Add enrichment module: `geoip_enrichment.py`
- Use local MaxMind GeoLite2 database or API-based lookup
- Cache enrichment results in SQLite
- Add UI fields in alert case modal
- Add GeoIP summary in PDF report

### Benefits

- Identify attack origins
- Detect suspicious geolocations
- Improve analyst investigation speed

## 3. Firewall Block/Unblock Audit Logs

### Objective

Track every automated and manual firewall action.

### Logged Fields

- Timestamp
- Analyst name
- Source IP
- Destination IP
- Action taken
- Rule triggered
- Reason
- Result
- Error message if action failed

### Example

```text
2026-07-17 10:30:45
Action: BLOCK
Source IP: 192.168.1.10
Reason: Port Scanning
Rule: Automated Playbook #4
Result: Success
```

### Implementation Plan

- Add `firewall_audit` table
- Log every `block_ip` and `unblock_ip` attempt
- Show audit records in Firewall Events tab
- Include firewall audit in PDF reports

### Benefits

- Compliance support
- Incident traceability
- Accountability
- Better debugging of failed firewall actions

## 4. Attack Replay Lab

### Objective

Provide a safe environment for validating detections and demonstrating the project.

### Simulated Attacks

- Port scan
- DNS tunneling pattern
- Brute force pattern
- HTTP flood
- ICMP flood
- Reverse shell indicator
- Suspicious beaconing

### Lab View Fields

- Command
- Description
- Expected detection
- Expected MITRE mapping
- Safety notes

### Example

```text
Command: nmap -sS -p 1-1000 -T3 -Pn <WINDOWS_IP>
Detection: PortScan
MITRE: T1046 - Network Service Discovery
```

### Benefits

- Strong demonstrations
- Analyst training
- Detection validation
- Placement interview readiness

## 5. Incident Correlation and Grouping

### Objective

Reduce alert fatigue by grouping related events into incidents.

### Correlation Keys

- Source IP
- Destination IP
- Threat type
- MITRE ATT&CK technique
- Time window
- Domain
- Targeted port

### Example

```text
Incident: 192.168.1.20::T1110
Technique: T1110 - Brute Force

Related alerts:
- Failed Login Attempts
- Password Spray
- Credential Stuffing
```

### Implementation Plan

- Add incident correlation rules
- Generate stable incident IDs
- Track first seen and last seen
- Add incident severity escalation
- Add incident timeline panel

### Benefits

- Faster investigation
- Less duplicate noise
- Better attack story reconstruction

## 6. Real-Time Sensor Health Monitoring

### Objective

Continuously monitor capture reliability and processing health.

### Metrics

- Sensor status:
  - Online
  - Offline
  - Degraded
- Packets captured
- Packets processed
- Dropped packets
- Capture errors
- Last packet time
- Selected network interface
- CPU usage
- Memory usage
- Disk usage

### Implementation Plan

- Add sensor heartbeat endpoint
- Store sensor health snapshots
- Add degraded state if no packet seen for threshold
- Add resource monitoring with `psutil`
- Add health panel in Sensor Debug tab

### Benefits

- Detect sensor failures
- Improve reliability
- Prove data integrity

## 7. AI Model Metrics and Drift Monitoring

### Objective

Monitor model quality and detect when the model becomes less reliable.

### Metrics

- Accuracy
- Precision
- Recall
- F1 score
- Total predictions
- Threat predictions
- Normal predictions
- Confidence trend
- Alert rate trend
- Feature drift score

### Implementation Plan

- Store every prediction summary
- Compare live feature distribution with training baseline
- Track confidence over time
- Add retraining recommendation status
- Add model report section in PDF

### Benefits

- Maintain model effectiveness
- Detect degraded model behavior
- Support retraining decisions

## 8. Analyst Investigation Workflow

### Objective

Implement a complete SOC analyst incident lifecycle so every alert can move through a structured investigation process.

### Incident States

| State | Description |
| --- | --- |
| New | Alert generated and awaiting analyst review. |
| Acknowledged | Analyst has reviewed the alert and accepted ownership. |
| Investigating | Active investigation is in progress. |
| Resolved | Threat has been confirmed, contained, and remediated. |
| False Positive | Alert was reviewed and determined to be non-malicious. |

### Workflow

```text
New
    |
    v
Acknowledged
    |
    v
Investigating
    |
    v
Resolved / False Positive
```

### Implementation Plan

- Add analyst owner field to incidents
- Add timeline entries for every status transition
- Add analyst comments and investigation notes
- Add false-positive suppression logic
- Add SLA timers for critical and high-severity incidents
- Add incident activity history in the case modal

### Benefits

- Structured investigations
- Better incident tracking
- SOC process alignment
- Improved handoff between analysts
- Stronger audit trail

## 9. Exportable Incident PDF Reports

### Objective

Generate professional incident reports that can be used for audits, management reviews, compliance evidence, and placement demonstrations.

### Report Sections

#### Executive Summary

- Total events analyzed
- Threats detected
- Critical alerts
- Firewall response summary
- Top indicators

#### Incident Overview

- Incident ID
- Threat name
- Severity
- Detection time
- Current status
- Analyst owner

#### Indicators

- Source IP addresses
- Destination IP addresses
- Domains
- URLs
- Hashes, if available in future telemetry
- Ports and protocols

#### Timeline

Chronological sequence of:

- Detection events
- Analyst actions
- Firewall actions
- Status changes
- Notifications

#### MITRE Mapping

- ATT&CK technique ID
- Technique name
- Tactic
- Detection explanation

#### Actions Taken

- IP blocks
- Unblocks
- Quarantine actions
- Notifications
- Analyst notes

#### Recommendations

- Immediate remediation steps
- Hardening suggestions
- Monitoring improvements
- Follow-up investigation tasks

### Implementation Plan

- Add incident-specific PDF export endpoint
- Include charts and tables using ReportLab
- Include page numbering and report branding
- Add raw appendix for alert evidence
- Add report filters by date range, severity, and incident ID

### Benefits

- Audit readiness
- Management reporting
- Compliance documentation
- Professional project presentation

## 10. Containerized Deployment

### Objective

Simplify deployment, improve portability, and support scalable enterprise architecture.

### Target Components

| Layer | Recommended Technology |
| --- | --- |
| Frontend | React / Next.js |
| Backend API | FastAPI / NestJS |
| Detection Engine | Python worker services |
| Database | PostgreSQL |
| Cache | Redis |
| Search Engine | Elasticsearch |
| Message Queue | RabbitMQ or Redis Streams |
| Deployment | Docker / Docker Compose |

### Target Deployment Flow

```text
Frontend
    |
    v
Backend API
    |
    v
Message Queue
    |
    v
Detection Workers
    |
    v
PostgreSQL + Elasticsearch + Redis
```

### Implementation Plan

- Add `Dockerfile` for backend
- Add `docker-compose.yml`
- Move configuration to `.env`
- Replace SQLite with PostgreSQL for production mode
- Add Redis for caching and worker queues
- Add Elasticsearch for log search
- Split packet capture worker from dashboard API

### Benefits

- Easy setup
- Consistent environments
- Better scalability
- Cleaner production deployment
- Easier cloud hosting

## 11. Architecture Documentation

### Objective

Provide professional documentation that explains the purpose, architecture, technology stack, installation process, API usage, screenshots, and future enhancements.

### README Contents

#### Project Overview

- Purpose
- Problem statement
- Target users
- Goals

#### System Architecture

```text
Frontend
    |
    v
API Gateway
    |
    v
Threat Detection Engine
    |
    v
Enrichment Services
    |
    v
SOAR Engine
    |
    v
Database and Search Layer
```

#### Technology Stack

| Area | Technology |
| --- | --- |
| Frontend | HTML/CSS/JavaScript now; React/Next.js future |
| Backend | Flask now; FastAPI/NestJS future |
| Database | SQLite now; PostgreSQL future |
| Caching | Redis future |
| Search | Elasticsearch future |
| AI/ML | Scikit-learn |
| Packet Capture | Scapy/Npcap |
| Deployment | Local now; Docker future |

#### Installation Guide

- Environment setup
- Dependency installation
- Dataset placement
- Model training
- Running dashboard
- Running live capture as Administrator
- Running Kali lab tests

#### Screenshots

- Dashboard Overview
- Threats tab
- Firewall Events tab
- Sensor Debug tab
- Reports tab
- PDF report sample

#### API Documentation

- `/alerts`
- `/summary`
- `/traffic-stats`
- `/capture/status`
- `/domains`
- `/logs`
- `/firewall`
- `/pcap-replay`
- `/export/incident-report.pdf`

#### Future Enhancements

- SOAR playbooks
- GeoIP/ASN enrichment
- Firewall audit logging
- Attack replay lab
- Incident correlation
- Sensor health monitoring
- AI model drift monitoring
- Containerized deployment

### Benefits

- Stronger placement presentation
- Easier setup for evaluators
- Professional engineering impression
- Clear future development path

## Phased Implementation Plan

### Phase 1: SOC Usability

- Tab-based dashboard
- Centralized logs
- Domain monitoring
- Professional PDF reports
- MITRE visibility

### Phase 2: Response and Audit

- Firewall audit logs
- SOAR playbook table
- Auto incident creation
- Notification webhooks

### Phase 3: Enrichment

- GeoIP
- ASN
- ISP
- Threat reputation
- Suspicious domain scoring

### Phase 4: Correlation and Health

- Incident correlation engine
- Sensor health monitoring
- Resource usage monitoring
- Alert deduplication improvements

### Phase 5: AI Governance

- Prediction history
- Confidence trend
- Feature drift
- Retraining recommendations
- Model version tracking

### Phase 6: Enterprise Deployment and Documentation

- Containerized deployment
- PostgreSQL migration
- Elasticsearch log search
- Full architecture documentation
- API documentation
- Screenshot-based README

## Placement Presentation Summary

Use this description in interviews:

> ThreatShark is an AI-assisted SOC/SOAR platform that captures live network traffic, detects cyber threats using behavioral rules and machine learning, enriches alerts with MITRE ATT&CK and domain intelligence, correlates alerts into incidents, supports firewall response, PCAP replay, sensor debugging, and generates professional SOC reports.

## Why This Stands Out

- Combines cybersecurity, machine learning, networking, dashboards, and automation
- Demonstrates live attack detection using Kali and Windows
- Uses real datasets such as CIC-IDS-2017
- Includes SOC analyst workflow
- Includes response capability through Windows Firewall
- Includes reports and audit-focused design
- Has a clear enterprise roadmap toward SIEM/SOAR maturity
