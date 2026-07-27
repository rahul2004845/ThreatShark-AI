const socket = io();

let alerts = [];
let activeAlertId = null;
let alertModal = null;

google.charts.load("current", {
    packages: ["corechart", "geochart"]
});

google.charts.setOnLoadCallback(loadAll);

document.addEventListener("DOMContentLoaded", () => {
    alertModal = new bootstrap.Modal(
        document.getElementById("alertModal")
    );

    document.getElementById("severityFilter").addEventListener("change", loadAlerts);
    document.getElementById("statusFilter").addEventListener("change", loadAlerts);
    const noiseToggle = document.getElementById("includeNoiseLogs");
    if (noiseToggle) noiseToggle.addEventListener("change", () => {
        loadLogs();
        loadDomains();
    });

    loadAll();
    setInterval(loadTrafficStats, 2000);
    setInterval(loadCaptureStatus, 2000);
    setInterval(loadAlerts, 5000);
    setInterval(loadSummary, 5000);
    setInterval(loadDomains, 5000);
    setInterval(loadLogs, 7000);
    setInterval(loadSensorHealth, 5000);
});

socket.on("connect", () => {
    console.log("Connected to ThreatShark");
});

socket.on("new_alert", (data) => {
    alerts.unshift(data);
    renderAlerts();
    loadSummary();
    loadGeoAttackMap();
    showNotification(`${data.threat} detected`);
});

socket.on("alert_updated", () => {
    loadAlerts();
});

function loadAll() {
    loadAlerts();
    loadSummary();
    loadTrafficStats();
    loadModelMetrics();
    loadIpLists();
    loadIncidents();
    loadFirewall();
    loadDrift();
    loadCaptureInterfaces();
    loadCaptureStatus();
    loadLogs();
    loadDomains();
    loadSensorHealth();
    loadSoar();
    loadModelMonitoring();
    loadAttackLab();
    loadProductionReadiness();
    loadProductionIntegrations();
    loadGeoAttackMap();
    loadSensors();
    loadDemoStatus();
}

function loadAlerts() {
    const severityElement = document.getElementById("severityFilter");
    const statusElement = document.getElementById("statusFilter");
    const severity = severityElement ? severityElement.value : "";
    const status = statusElement ? statusElement.value : "";
    const params = new URLSearchParams({ limit: "200" });

    if (severity) params.append("severity", severity);
    if (status) params.append("status", status);

    fetch(`/alerts?${params.toString()}`)
        .then(res => res.json())
        .then(data => {
            alerts = data;
            renderAlerts();
            loadGeoPanel();
            loadGeoAttackMap();
            loadSolvedCases();
        })
        .catch(err => console.error("Alert load failed", err));
}

function renderAlerts() {
    const table = document.getElementById("alertTable");
    const timeline = document.getElementById("timeline");
    if (!table || !timeline) return;

    if (!alerts.length) {
        table.innerHTML = `<tr><td colspan="6" class="text-center text-secondary">No alerts yet</td></tr>`;
        timeline.innerHTML = `<div class="text-secondary">No timeline events</div>`;
        return;
    }

    table.innerHTML = alerts.map(alert => {
        const time = formatTime(alert.timestamp);
        const confidence = alert.confidence || "0%";
        const isFalsePositive = Boolean(Number(alert.false_positive || 0));
        const displayStatus = isFalsePositive
            ? "FALSE_POSITIVE"
            : (alert.status || "NEW");
        const rowClass = isFalsePositive || displayStatus === "RESOLVED"
            ? "alert-closed"
            : "";
        const source = formatEndpoint(
            alert.source_ip || alert.ip || "Unknown",
            alert.source_domain || ""
        );
        const destination = formatEndpoint(
            alert.destination_ip || "Unknown",
            alert.destination_domain || ""
        );
        const mitre = alert.mitre_id || (alert.mitre ? alert.mitre.id : "N/A");
        const engine = alert.engine || "REAL";

        return `
            <tr class="${rowClass}">
                <td>${time}</td>
                <td>
                    <strong>${isFalsePositive ? "False Positive: " : ""}${escapeHtml(alert.threat)}</strong><br>
                    <small>${source} -> ${destination}</small><br>
                    <small>${escapeHtml(mitre)} | ${sourceBadge(engine)}</small>
                </td>
                <td class="evidence">
                    ${escapeHtml(alert.protocol || "")}
                    ${alert.source_port || 0} -> ${alert.destination_port || 0}<br>
                    packets=${alert.packet_count || 0},
                    bytes=${alert.byte_count || 0},
                    confidence=${escapeHtml(confidence)}<br>
                    ${escapeHtml(alert.basis || "")}
                </td>
                <td>
                    <span class="badge-severity severity-${escapeHtml(alert.severity)}">
                        ${escapeHtml(alert.severity)}
                    </span>
                </td>
                <td>${statusBadge(displayStatus)}</td>
                <td>
                    <button class="btn btn-sm btn-outline-info" onclick="openAlert(${alert.id})">
                        Case
                    </button>
                </td>
            </tr>
        `;
    }).join("");

    timeline.innerHTML = alerts.slice(0, 20).map(alert => `
        <div class="timeline-item">
            <small class="text-secondary">${formatTime(alert.timestamp)}</small>
            <strong>${escapeHtml(alert.threat)} | ${escapeHtml(alert.severity)}</strong>
            <span>${escapeHtml(alert.source_ip || alert.ip || "Unknown")}</span>
        </div>
    `).join("");
}

function loadSummary() {
    fetch("/summary")
        .then(res => res.json())
        .then(summary => {
            const severity = summary.severity || {};

            updateField("totalAlerts", summary.total || 0);
            updateField("criticalAlerts", severity.CRITICAL || 0);
            updateField("highAlerts", severity.HIGH || 0);

            renderList("topSources", summary.top_sources, "source_ip");
            renderList("topPorts", summary.top_ports, "destination_port");
            renderMitre(summary.mitre || []);
            drawCharts(summary);
            loadIncidents();
            loadFirewall();
        })
        .catch(err => console.error("Summary load failed", err));
}

function loadTrafficStats() {
    fetch("/traffic-stats")
        .then(res => res.json())
        .then(data => {
            updateField("packetCount", data.total_packets || 0);
            updateField("ppsCount", data.pps || 0);
            updateField("tcpCount", data.tcp || 0);
            updateField("udpCount", data.udp || 0);
            updateField("icmpCount", data.icmp || 0);
            updateField("uniqueIps", data.unique_ips || 0);
            renderLastConnection(data.last_connection || {});
            renderPortCounters("topTcpServices", data.top_tcp_ports || {});
            renderPortCounters("topUdpServices", data.top_udp_ports || {});
        })
        .catch(err => console.error("Traffic stats failed", err));
}

function loadLogs() {
    const search = document.getElementById("logSearch");
    const category = document.getElementById("logCategory");
    const includeNoise = document.getElementById("includeNoiseLogs");
    const params = new URLSearchParams({ limit: "200" });

    if (search && search.value) params.append("q", search.value);
    if (category && category.value) params.append("category", category.value);
    if (includeNoise && includeNoise.checked) params.append("include_noise", "true");

    fetch(`/logs?${params.toString()}`)
        .then(res => res.json())
        .then(rows => renderLogs(rows))
        .catch(err => console.error("Logs failed", err));
}

function renderLogs(rows) {
    const table = document.getElementById("logTable");
    if (!table) return;

    table.innerHTML = rows.length
        ? rows.map(row => `
            <tr>
                <td>${formatTime(row.timestamp)}</td>
                <td><span class="badge bg-secondary">${escapeHtml(row.category)}</span></td>
                <td>${escapeHtml(row.source || "")}</td>
                <td>${escapeHtml(row.message || "")}</td>
                <td class="evidence">${escapeHtml(row.details || "")}</td>
            </tr>
        `).join("")
        : `<tr><td colspan="5" class="text-center text-secondary">No logs yet</td></tr>`;
}

function exportLogsCsv() {
    fetch("/logs?limit=1000")
        .then(res => res.json())
        .then(rows => {
            const headers = ["timestamp", "category", "source", "message", "details"];
            const csvRows = [
                headers.join(","),
                ...rows.map(row => headers.map(header => csvCell(row[header])).join(","))
            ];
            const blob = new Blob([csvRows.join("\n")], { type: "text/csv" });
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = "threatshark_logs.csv";
            link.click();
            URL.revokeObjectURL(url);
        });
}

function loadDomains() {
    const includeNoise = document.getElementById("includeNoiseLogs");
    const suffix = includeNoise && includeNoise.checked ? "&include_noise=true" : "";

    fetch(`/domains?limit=100${suffix}`)
        .then(res => res.json())
        .then(data => renderDomains(data.events || [], data.top_domains || []))
        .catch(err => console.error("Domains failed", err));
}

function renderDomains(events, topDomains) {
    const container = document.getElementById("domainStream");
    if (!container) return;

    const topRows = topDomains.length
        ? topDomains.map(row => `
            <div class="list-row">
                <span>${escapeHtml(row.domain)}</span>
                <strong>${row.count}</strong>
            </div>
        `).join("")
        : `<div class="text-secondary">No domain activity yet</div>`;

    const eventRows = events.slice(0, 12).map(event => `
        <div class="domain-event">
            <small>${formatTime(event.timestamp)}</small>
            <strong>${escapeHtml(event.domain)}</strong>
            <span>
                ${escapeHtml(event.evidence || "")}
                <span class="badge bg-secondary">${escapeHtml(event.category || "domain")}</span>
            </span>
        </div>
    `).join("");

    container.innerHTML = `
        <div class="mb-3">${topRows}</div>
        <div class="domain-event-list">${eventRows || ""}</div>
    `;
}

function loadSensorHealth() {
    fetch("/sensor-health")
        .then(res => res.json())
        .then(data => {
            const panel = document.getElementById("sensorHealth");
            if (!panel) return;

            panel.innerHTML = `
                <span>Status <strong>${escapeHtml(data.status)}</strong></span>
                <span>Captured <strong>${data.packets_captured || 0}</strong></span>
                <span>Processed <strong>${data.packets_processed || 0}</strong></span>
                <span>Dropped <strong>${data.dropped_packets || 0}</strong></span>
                <span>CPU <strong>${escapeHtml(data.cpu_percent)}</strong></span>
                <span>Memory <strong>${escapeHtml(data.memory_percent)}</strong></span>
                <span>Total Stats <strong>${data.total_dashboard_packets || 0}</strong></span>
                <span>Note <strong>${escapeHtml(data.resource_note || "OK")}</strong></span>
            `;
        });
}

function loadSoar() {
    Promise.all([
        fetch("/soar/playbooks").then(res => res.json()),
        fetch("/soar/runs").then(res => res.json())
    ])
        .then(([playbooks, runs]) => {
            const playbookRows = playbooks.map(item => `
                <div class="list-row">
                    <span>${escapeHtml(item.name)}</span>
                    <strong>${item.enabled ? "ON" : "OFF"}</strong>
                </div>
            `).join("");

            const runRows = runs.slice(0, 3).map(item => `
                <div class="list-row">
                    <span>${escapeHtml(item.threat)}<br><small>${formatTime(item.timestamp)}</small></span>
                    <strong>${escapeHtml(item.status)}</strong>
                </div>
            `).join("");

            setPanels(
                ["soarPanel", "enterpriseSoarPanel"],
                playbookRows + (runRows || `<div class="text-secondary">No playbook runs yet</div>`)
            );
        });
}

function loadModelMonitoring() {
    fetch("/model-monitoring")
        .then(res => res.json())
        .then(data => {
            const rows = [
                ["Total Predictions", data.total_predictions || 0],
                ["Threat Predictions", data.threat_predictions || 0],
                ["Normal Predictions", data.normal_predictions || 0],
            ];

            setPanels(["modelMonitoringPanel", "enterpriseModelMonitoringPanel"], rows.map(row => `
                <div class="list-row">
                    <span>${escapeHtml(row[0])}</span>
                    <strong>${row[1]}</strong>
                </div>
            `).join(""));
        });
}

function loadAttackLab() {
    fetch("/attack-lab")
        .then(res => res.json())
        .then(rows => {
            setPanels(["attackLabPanel", "enterpriseAttackLabPanel"], rows.slice(0, 6).map(row => `
                <div class="list-row">
                    <span>
                        <strong>${escapeHtml(row.name)}</strong><br>
                        <small>${escapeHtml(row.expected_detection)} | ${escapeHtml(row.mitre_id)}</small><br>
                        <small>${escapeHtml(row.command)}</small>
                    </span>
                </div>
            `).join(""));
        });
}

function loadProductionReadiness() {
    fetch("/production-readiness")
        .then(res => res.json())
        .then(data => {
            const panel = document.getElementById("productionReadinessPanel");
            if (!panel) return;

            const implemented = (data.implemented || []).slice(0, 10).map(item => `
                <div class="list-row">
                    <span>${escapeHtml(item)}</span>
                    <strong>DONE</strong>
                </div>
            `).join("");

            const limitations = (data.limitations || []).slice(0, 5).map(item => `
                <div class="list-row">
                    <span>
                        <strong>${escapeHtml(item.area)}</strong><br>
                        <small>${escapeHtml(item.limitation)}</small><br>
                        <small>${escapeHtml(item.production_fix)}</small>
                    </span>
                    <span class="badge bg-warning text-dark">LIMIT</span>
                </div>
            `).join("");

            panel.innerHTML = `
                <div class="list-row">
                    <span>Readiness Score</span>
                    <strong>${data.score || 0}%</strong>
                </div>
                ${implemented}
                ${limitations}
            `;
        });
}

function loadProductionIntegrations() {
    fetch("/production/integrations")
        .then(res => res.json())
        .then(data => {
            const panel = document.getElementById("productionIntegrationsPanel");
            if (!panel) return;

            const rows = [
                ["Primary Database", data.database?.primary || "unknown"],
                ["PostgreSQL", data.postgres?.status || "unknown"],
                ["PostgreSQL Mode", data.database?.postgres_primary ? "PRIMARY" : "fallback/mirror"],
                ["GeoIP Database", data.geoip?.status || "unknown"],
                ["GeoIP City DB", data.geoip?.city_database_path || "not configured"],
                ["GeoIP ASN DB", data.geoip?.asn_database_path || "not configured"],
                ["Distributed Sensors", `${data.distributed_sensors?.online || 0}/${data.distributed_sensors?.registered || 0} online`],
            ];

            panel.innerHTML = rows.map(row => `
                <div class="list-row">
                    <span>${escapeHtml(row[0])}</span>
                    <strong>${escapeHtml(row[1])}</strong>
                </div>
            `).join("");
        })
        .catch(() => {
            updateField("productionIntegrationsPanel", "Integration health unavailable");
        });
}

function loadSensors() {
    fetch("/sensors")
        .then(res => {
            if (!res.ok) throw new Error("not authorized");
            return res.json();
        })
        .then(rows => {
            const panel = document.getElementById("distributedSensorsPanel");
            if (!panel) return;

            panel.innerHTML = rows.length
                ? rows.map(row => `
                    <div class="list-row">
                        <span>
                            <strong>${escapeHtml(row.sensor_id)}</strong><br>
                            <small>${escapeHtml(row.hostname || "unknown host")} | ${escapeHtml(row.interface || "default")}</small><br>
                            <small>last seen: ${formatTime(row.last_seen)}</small>
                        </span>
                        <strong>${escapeHtml(row.status)}</strong>
                    </div>
                `).join("")
                : `<div class="text-secondary">No distributed sensors registered yet</div>`;
        })
        .catch(() => {
            const panel = document.getElementById("distributedSensorsPanel");
            if (panel) panel.innerHTML = `<div class="text-secondary">Login as analyst/admin to view sensors</div>`;
        });
}

function loadGeoPanel() {
    const panel = document.getElementById("enterpriseGeoPanel");
    if (!panel) return;

    const candidate = alerts.find(alert => alert.source_ip || alert.ip);
    const ip = candidate ? (candidate.source_ip || candidate.ip) : "8.8.8.8";

    fetch(`/geoip/${encodeURIComponent(ip)}`)
        .then(res => res.json())
        .then(data => {
            panel.innerHTML = `
                <div class="list-row"><span>IP</span><strong>${escapeHtml(data.ip)}</strong></div>
                <div class="list-row"><span>Scope</span><strong>${escapeHtml(data.scope)}</strong></div>
                <div class="list-row"><span>Country</span><strong>${escapeHtml(data.country)}</strong></div>
                <div class="list-row"><span>ASN</span><strong>${escapeHtml(data.asn)}</strong></div>
                <div class="list-row"><span>Provider</span><strong>${escapeHtml(data.provider)}</strong></div>
                <div class="list-row"><span>Reputation</span><strong>${escapeHtml(data.reputation)}</strong></div>
            `;
        })
        .catch(() => {
            panel.innerHTML = `<div class="text-secondary">GeoIP enrichment unavailable</div>`;
        });
}

function loadGeoAttackMap() {
    const mapElement = document.getElementById("geoAttackMap");
    const listElement = document.getElementById("geoAttackList");
    const noteElement = document.getElementById("geoAttackNote");

    if (!mapElement || !listElement) return;

    fetch("/geoip/attack-map?limit=500")
        .then(res => res.json())
        .then(data => {
            const points = data.points || [];
            if (noteElement) noteElement.textContent = data.note || "";
            renderGeoAttackList(points);
            drawGeoAttackMap(points);
        })
        .catch(err => {
            console.error("Geo attack map failed", err);
            mapElement.innerHTML = `<div class="text-secondary">GeoIP attack map unavailable</div>`;
            listElement.innerHTML = `<div class="text-secondary">No attack origin data</div>`;
        });
}

function drawGeoAttackMap(points) {
    const mapElement = document.getElementById("geoAttackMap");
    if (!mapElement) return;

    if (!google.visualization || !google.visualization.GeoChart) {
        mapElement.innerHTML = `<div class="text-secondary">Loading GeoIP globe...</div>`;
        setTimeout(() => drawGeoAttackMap(points), 700);
        return;
    }

    if (!points.length) {
        mapElement.innerHTML = `<div class="text-secondary">No geolocated alerts yet</div>`;
        return;
    }

    const rows = [
        ["Latitude", "Longitude", "Attack Origin", "Alert Count"]
    ];

    points.forEach(point => {
        rows.push([
            Number(point.latitude),
            Number(point.longitude),
            `${point.ip} | ${point.city}, ${point.country} | ${point.risk_level}`,
            Number(point.alert_count || 0)
        ]);
    });

    const chart = new google.visualization.GeoChart(mapElement);
    chart.draw(
        google.visualization.arrayToDataTable(rows),
        {
            backgroundColor: "#151c2c",
            datalessRegionColor: "#1f2937",
            defaultColor: "#38bdf8",
            displayMode: "markers",
            colorAxis: {
                colors: ["#38bdf8", "#f59e0b", "#dc2626"]
            },
            magnifyingGlass: {
                enable: true,
                zoomFactor: 5
            },
            legend: {
                textStyle: { color: "#cbd5e1" }
            },
            keepAspectRatio: true
        }
    );
}

function renderGeoAttackList(points) {
    const container = document.getElementById("geoAttackList");
    if (!container) return;

    container.innerHTML = points.length
        ? points.slice(0, 8).map(point => `
            <div class="list-row">
                <span>
                    <strong>${escapeHtml(point.ip)}</strong><br>
                    <small>${escapeHtml(point.city)}, ${escapeHtml(point.country)} | ${escapeHtml(point.asn)}</small><br>
                    <small>${escapeHtml(point.provider)} | ${escapeHtml(point.reputation)}</small>
                </span>
                <span>
                    <span class="badge ${riskBadgeClass(point.risk_level)}">${escapeHtml(point.risk_level)}</span><br>
                    <strong>${point.alert_count}</strong>
                </span>
            </div>
        `).join("")
        : `<div class="text-secondary">No attack origin data yet</div>`;
}

function renderLastConnection(connection) {
    if (!connection.source_ip) {
        updateField("lastConnection", "No live connection yet");
        return;
    }

    updateField(
        "lastConnection",
        `${connection.source_ip} -> ${connection.destination_ip} | ` +
        `${connection.protocol} ${connection.destination_port || ""} ` +
        `${connection.service || ""}`
    );
}

function renderPortCounters(id, counters) {
    const container = document.getElementById(id);
    if (!container) return;

    const rows = Object.entries(counters || {});

    container.innerHTML = rows.length
        ? rows.map(([service, count]) => `
            <div class="list-row">
                <span>${escapeHtml(service)}</span>
                <strong>${count}</strong>
            </div>
        `).join("")
        : `<div class="text-secondary">No traffic yet</div>`;
}

function loadCaptureInterfaces() {
    fetch("/capture/interfaces")
        .then(res => res.json())
        .then(data => {
            const select = document.getElementById("interfaceSelect");
            if (!select) return;

            const selected = data.selected || "";
            const interfaces = data.interfaces || [];
            const options = [
                `<option value="">Scapy default</option>`,
                ...interfaces.map(name => `
                    <option value="${escapeHtml(name)}" ${name === selected ? "selected" : ""}>
                        ${escapeHtml(name)}
                    </option>
                `)
            ];

            select.innerHTML = options.join("");
        });
}

function saveInterface() {
    const select = document.getElementById("interfaceSelect");
    const selected = select ? select.value : "";

    fetch("/capture/interface", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ interface: selected })
    })
        .then(res => res.json())
        .then(data => {
            alert(data.message || "Interface saved. Restart live_capture.py.");
            loadCaptureInterfaces();
        });
}

function loadCaptureStatus() {
    fetch("/capture/status")
        .then(res => res.json())
        .then(data => {
            updateField("captureInterface", data.interface || "default");
            updateField("lastPacketTime", data.last_packet_time || "N/A");
            renderSensorDebug(data.debug || {});
        });
}

function renderSensorDebug(debug) {
    updateField("debugSourceIp", debug.last_source_ip || "N/A");
    updateField("debugDestinationIp", debug.last_destination_ip || "N/A");
    updateField("debugProtocol", debug.last_protocol || "N/A");
    updateField("debugDestinationPort", debug.last_destination_port || "N/A");
    updateField("debugSynCount", debug.syn_count || 0);
    updateField("debugUniquePorts", debug.unique_ports_seen || 0);
    updateField("debugReason", debug.reason || "No packets analyzed yet");
}

function loadModelMetrics() {
    fetch("/model-metrics")
        .then(res => {
            if (!res.ok) throw new Error("missing metrics");
            return res.json();
        })
        .then(metrics => {
            updateField("modelAccuracy", `${Math.round((metrics.accuracy || 0) * 100)}%`);

            const selectedModel = `
                <div class="list-row">
                    <span>Selected Model</span>
                    <strong>${escapeHtml(metrics.selected_model || "RandomForest")}</strong>
                </div>
                <div class="list-row">
                    <span>Macro F1</span>
                    <strong>${pct(metrics.macro_f1 || 0)}</strong>
                </div>
            `;

            const comparison = Object.entries(metrics.model_comparison || {}).map(([name, result]) => `
                <div class="list-row">
                    <span>${escapeHtml(name)}</span>
                    <span>Acc ${pct(result.accuracy)} | F1 ${pct(result.macro_f1)}</span>
                </div>
            `).join("");

            const rows = (metrics.labels || []).map(label => {
                const report = metrics.classification_report[label] || {};

                return `
                    <div class="list-row">
                        <span>${escapeHtml(label)}</span>
                        <span>P ${pct(report.precision)} | R ${pct(report.recall)} | F1 ${pct(report["f1-score"])}</span>
                    </div>
                `;
            }).join("");

            document.getElementById("modelMetrics").innerHTML =
                selectedModel + comparison + (rows || "No metrics yet");
        })
        .catch(() => {
            document.getElementById("modelMetrics").innerHTML =
                `<div class="text-secondary">Train the model to generate metrics.</div>`;
        });
}

function drawCharts(summary) {
    if (!google.visualization) return;

    const severity = summary.severity || {};
    const severityData = google.visualization.arrayToDataTable([
        ["Severity", "Count"],
        ["Critical", severity.CRITICAL || 0],
        ["High", severity.HIGH || 0],
        ["Medium", severity.MEDIUM || 0],
        ["Low", severity.LOW || 0]
    ]);

    new google.visualization.ColumnChart(
        document.getElementById("severityChart")
    ).draw(severityData, chartOptions());

    const threatRows = [["Threat", "Count"]];
    (summary.threats || []).forEach(row => {
        threatRows.push([row.threat, row.count]);
    });

    if (threatRows.length === 1) {
        threatRows.push(["None", 0]);
    }

    const threatData = google.visualization.arrayToDataTable(threatRows);

    new google.visualization.PieChart(
        document.getElementById("threatChart")
    ).draw(threatData, chartOptions());
}

function chartOptions() {
    return {
        backgroundColor: "transparent",
        legend: { textStyle: { color: "#cbd5e1" } },
        hAxis: { textStyle: { color: "#cbd5e1" } },
        vAxis: { textStyle: { color: "#cbd5e1" } },
        chartArea: { width: "80%", height: "70%" }
    };
}

function renderList(id, rows, key) {
    const container = document.getElementById(id);
    const data = rows || [];

    container.innerHTML = data.length
        ? data.map(row => `
            <div class="list-row">
                <span>${escapeHtml(row[key] || "Unknown")}</span>
                <strong>${row.count}</strong>
            </div>
        `).join("")
        : `<div class="text-secondary">No data yet</div>`;
}

function renderMitre(rows) {
    const container = document.getElementById("mitreMatrix");

    container.innerHTML = rows.length
        ? rows.map(row => `
            <div class="list-row">
                <span>
                    <strong>${escapeHtml(row.mitre_id || "N/A")}</strong><br>
                    <small>${escapeHtml(row.mitre_name || "")}</small>
                </span>
                <strong>${row.count}</strong>
            </div>
        `).join("")
        : `<div class="text-secondary">No MITRE hits yet</div>`;
}

function openAlert(id) {
    const alert = alerts.find(item => item.id === id);
    if (!alert) return;

    activeAlertId = id;

    document.getElementById("modalAlertDetails").innerHTML = `
        <div class="row g-2">
            <div class="col-md-6"><strong>Threat:</strong> ${escapeHtml(alert.threat)}</div>
            <div class="col-md-6"><strong>Severity:</strong> ${escapeHtml(alert.severity)}</div>
            <div class="col-md-6"><strong>Source:</strong> ${formatEndpoint(alert.source_ip || alert.ip || "", alert.source_domain || "")}</div>
            <div class="col-md-6"><strong>Destination:</strong> ${formatEndpoint(alert.destination_ip || "", alert.destination_domain || "")}</div>
            <div class="col-md-6"><strong>Protocol:</strong> ${escapeHtml(alert.protocol || "")}</div>
            <div class="col-md-6"><strong>MITRE:</strong> ${escapeHtml(alert.mitre_id || "N/A")}</div>
            <div class="col-12"><strong>Basis:</strong> ${escapeHtml(alert.basis || "")}</div>
        </div>
    `;

    document.getElementById("analystOwner").value = alert.analyst_owner || "Unassigned";
    document.getElementById("analystNote").value = alert.analyst_note || "";
    document.getElementById("closedReason").value = alert.closed_reason || "";
    document.getElementById("falsePositive").checked = Boolean(alert.false_positive);
    loadExplanation(id);
    alertModal.show();
}

function loadExplanation(id) {
    fetch(`/explain/${id}`)
        .then(res => res.json())
        .then(data => {
            const explanation = data.explanation || [];
            const intel = data.intel || {};
            const rows = [
                `<div class="list-row"><span>Intel</span><strong>${escapeHtml(intel.reputation || "unknown")} / ${escapeHtml(intel.scope || "")}</strong></div>`,
                ...explanation.map(item => `
                    <div class="list-row">
                        <span>${escapeHtml(item.feature)} = ${escapeHtml(item.value)}</span>
                        <strong>${escapeHtml(item.importance)}</strong>
                    </div>
                `)
            ];

            document.getElementById("modalExplainability").innerHTML =
                rows.join("") || `<div class="text-secondary">No explanation stored</div>`;
        });
}

function saveAlertStatus(status) {
    if (!activeAlertId) return;

    fetch(`/alerts/${activeAlertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            status,
            analyst_owner: document.getElementById("analystOwner").value,
            analyst_note: document.getElementById("analystNote").value,
            closed_reason: document.getElementById("closedReason").value,
            false_positive: document.getElementById("falsePositive").checked
        })
    })
        .then(res => res.json())
        .then(() => {
            alertModal.hide();
            loadAlerts();
            loadSolvedCases();
            loadSummary();
        });
}

function loadSolvedCases() {
    const container = document.getElementById("solvedCases");
    if (!container) return;

    fetch("/alerts?closed_only=true&include_closed=true&limit=20")
        .then(res => res.json())
        .then(rows => {
            container.innerHTML = rows.length
                ? rows.map(alert => {
                    const status = Number(alert.false_positive || 0)
                        ? "FALSE_POSITIVE"
                        : (alert.status || "RESOLVED");

                    return `
                        <div class="list-row">
                            <span>
                                <strong>${escapeHtml(alert.threat)}</strong><br>
                                <small>${formatEndpoint(alert.source_ip || "", alert.source_domain || "")} -> ${formatEndpoint(alert.destination_ip || "", alert.destination_domain || "")}</small><br>
                                <small>${formatTime(alert.timestamp)} | ${escapeHtml(alert.closed_reason || alert.analyst_note || "Closed case")}</small>
                            </span>
                            ${statusBadge(status)}
                        </div>
                    `;
                }).join("")
                : `<div class="text-secondary">No solved cases yet</div>`;
        })
        .catch(() => {
            container.innerHTML = `<div class="text-secondary">Solved cases unavailable</div>`;
        });
}

function loadIpLists() {
    fetch("/soc/ip-lists")
        .then(res => res.json())
        .then(rows => {
            document.getElementById("ipLists").innerHTML = rows.length
                ? rows.map(row => `
                    <div class="list-row">
                        <span>
                            <strong>${escapeHtml(row.ip)}</strong>
                            <small class="text-secondary">${escapeHtml(row.reason || "")}</small>
                        </span>
                        <span>
                            <span class="badge ${row.list_type === "block" ? "bg-danger" : "bg-success"}">
                                ${escapeHtml(row.list_type)}
                            </span>
                            <button class="btn btn-sm btn-outline-light ms-2" onclick="deleteIpList('${escapeHtml(row.ip)}')">
                                Remove
                            </button>
                        </span>
                    </div>
                `).join("")
                : `<div class="text-secondary">No allowlist/blocklist entries</div>`;
        });
}

function loadIncidents() {
    fetch("/incidents")
        .then(res => res.json())
        .then(rows => {
            document.getElementById("incidentList").innerHTML = rows.length
                ? rows.map(row => `
                    <div class="list-row">
                        <span>
                            <strong>${escapeHtml(row.threat)}</strong><br>
                            <small>${escapeHtml(row.source_ip)} | ${escapeHtml(row.mitre_ids || "N/A")}</small>
                        </span>
                        <strong>${row.alert_count}</strong>
                    </div>
                `).join("")
                : `<div class="text-secondary">No incidents yet</div>`;
        });
}

function loadFirewall() {
    fetch("/firewall")
        .then(res => res.json())
        .then(data => {
            const blocked = data.blocked || [];
            const allowed = data.allowed || [];
            const events = data.events || [];
            const audit = data.audit || [];
            renderEnterpriseAudit(audit);
            const rows = [
                ...events.slice(0, 20).map(row => `
                    <div class="list-row">
                        <span>
                            <strong>${escapeHtml(row.action || "OBSERVE")}</strong>
                            ${escapeHtml(row.source_ip || "Unknown")} ->
                            ${escapeHtml(row.destination_ip || "Unknown")}
                            ${escapeHtml(row.protocol || "")}/${row.destination_port || 0}<br>
                            <small>${formatTime(row.timestamp)} | ${escapeHtml(row.rule || "")}</small><br>
                            <small>${escapeHtml(row.details || "")}</small>
                        </span>
                        <span class="badge ${row.action === "BLOCK" ? "bg-danger" : "bg-secondary"}">
                            ${escapeHtml(row.action || "OBSERVE")}
                        </span>
                    </div>
                `),
                ...audit.slice(0, 10).map(row => `
                    <div class="list-row">
                        <span>
                            <strong>${escapeHtml(row.action)} audit</strong>
                            ${escapeHtml(row.source_ip || "")}<br>
                            <small>${formatTime(row.timestamp)} | ${escapeHtml(row.result || "")}</small><br>
                            <small>${escapeHtml(row.reason || row.error || "")}</small>
                        </span>
                        <span class="badge bg-dark">${escapeHtml(row.analyst || "system")}</span>
                    </div>
                `),
                ...blocked.map(row => `
                    <div class="list-row">
                        <span><strong>${escapeHtml(row.ip)}</strong><br><small>${escapeHtml(row.reason || "")}</small></span>
                        <button class="btn btn-sm btn-outline-light" onclick="deleteIpList('${escapeHtml(row.ip)}')">Unblock</button>
                    </div>
                `),
                ...allowed.slice(0, 5).map(row => `
                    <div class="list-row">
                        <span>${escapeHtml(row.ip)}</span>
                        <span class="badge bg-success">allow</span>
                    </div>
                `)
            ];

            document.getElementById("firewallState").innerHTML =
                rows.join("") || `<div class="text-secondary">No firewall actions yet</div>`;
        });
}

function renderEnterpriseAudit(audit) {
    const panel = document.getElementById("enterpriseAuditPanel");
    if (!panel) return;

    panel.innerHTML = audit.length
        ? audit.slice(0, 15).map(row => `
            <div class="list-row">
                <span>
                    <strong>${escapeHtml(row.action)} | ${escapeHtml(row.result)}</strong><br>
                    <small>${formatTime(row.timestamp)} | ${escapeHtml(row.source_ip || "")}</small><br>
                    <small>${escapeHtml(row.reason || row.error || "")}</small>
                </span>
                <span class="badge bg-secondary">${escapeHtml(row.analyst || "system")}</span>
            </div>
        `).join("")
        : `<div class="text-secondary">No firewall audit records yet</div>`;
}

function loadDrift() {
    fetch("/drift")
        .then(res => res.json())
        .then(data => {
            const rows = data.features || [];
            document.getElementById("driftPanel").innerHTML = rows.length
                ? rows.slice(0, 8).map(row => `
                    <div class="list-row">
                        <span>${escapeHtml(row.feature)}<br><small>live ${row.live_mean} vs train ${row.training_mean}</small></span>
                        <strong>${escapeHtml(row.status)}</strong>
                    </div>
                `).join("")
                : `<div class="text-secondary">${escapeHtml(data.message || "No drift data yet")}</div>`;
        });
}

function loadDemoStatus() {
    fetch("/demo-mode/status")
        .then(res => res.json())
        .then(data => {
            const enabled = Boolean(data.enabled);
            const toggle = document.getElementById("demoToggle");
            const status = document.getElementById("demoStatus");

            if (toggle) toggle.checked = enabled;
            if (status) {
                status.innerText = enabled
                    ? "Simulation is enabled."
                    : "Simulation is disabled. Real-time mode is active.";
            }

            document.querySelectorAll(".sim-btn").forEach(button => {
                button.disabled = !enabled;
            });
        });
}

function setDemoMode() {
    const toggle = document.getElementById("demoToggle");
    const enabled = toggle ? toggle.checked : false;

    fetch("/demo-mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled })
    })
        .then(res => res.json())
        .then(() => loadDemoStatus());
}

function simulateAttack(scenario) {
    fetch(`/simulate/${scenario}`, { method: "POST" })
        .then(res => res.json())
        .then(data => {
            if (data.status === "disabled") {
                document.getElementById("demoStatus").innerText = data.message;
            }
            loadAll();
        });
}

function demoMode() {
    fetch("/demo-mode", { method: "POST" })
        .then(res => res.json())
        .then(data => {
            if (data.status === "disabled") {
                document.getElementById("demoStatus").innerText = data.message;
            }
            loadAll();
        });
}

function clearDemoData() {
    fetch("/clear-demo-data", { method: "POST" })
        .then(res => res.json())
        .then(data => {
            document.getElementById("demoStatus").innerText =
                `Cleared ${data.deleted || 0} demo alerts.`;
            loadAll();
        });
}

function uploadPcap() {
    const input = document.getElementById("pcapFile");
    const status = document.getElementById("pcapStatus");

    if (!input.files.length) {
        status.innerText = "Choose a PCAP file first.";
        return;
    }

    const form = new FormData();
    form.append("pcap", input.files[0]);
    status.innerText = "Replaying PCAP...";

    fetch("/pcap-replay", {
        method: "POST",
        body: form
    })
        .then(res => res.json())
        .then(data => {
            status.innerText = `Analyzed ${data.flows_analyzed || 0} flows, generated ${data.alerts_generated || 0} alerts.`;
            renderPcapLogs(data.network_logs || []);
            loadAll();
        })
        .catch(() => {
            status.innerText = "PCAP replay failed.";
        });
}

function renderPcapLogs(logs) {
    const container = document.getElementById("pcapLogs");
    if (!container) return;

    container.innerHTML = logs.length
        ? logs.slice(0, 12).map(log => `
            <div class="list-row">
                <span>
                    <strong>${escapeHtml(log.threat || "Benign")}</strong>
                    ${sourceBadge(log.engine || "PCAP")}<br>
                    <small>
                        ${formatEndpoint(log.source_ip || "Unknown", log.source_domain || "")} ->
                        ${formatEndpoint(log.destination_ip || "Unknown", log.destination_domain || "")} |
                        ${escapeHtml(log.protocol || "")}
                        ${log.source_port || 0} -> ${log.destination_port || 0}
                    </small><br>
                    <small>${escapeHtml(log.basis || "")}</small>
                </span>
                <strong>${escapeHtml(log.severity || "LOW")}</strong>
            </div>
        `).join("")
        : `<div class="text-secondary">No PCAP network logs yet</div>`;
}

function addIpList() {
    const status = document.getElementById("ipListStatus");
    if (status) status.textContent = "Updating IP list...";

    fetch("/soc/ip-lists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            ip: document.getElementById("listIp").value,
            list_type: document.getElementById("listType").value,
            reason: document.getElementById("listReason").value
        })
    })
        .then(res => res.json().then(data => ({ ok: res.ok, data })))
        .then(({ ok, data }) => {
            if (status) {
                status.textContent = ok
                    ? (data.firewall?.reason || "IP list updated")
                    : (data.message || "IP list update failed");
            }
            document.getElementById("listIp").value = "";
            document.getElementById("listReason").value = "";
            loadIpLists();
            loadFirewall();
        });
}

function deleteIpList(ip) {
    const status = document.getElementById("ipListStatus");
    if (status) status.textContent = `Removing ${ip}...`;

    fetch(`/soc/ip-lists/${encodeURIComponent(ip)}/remove`, {
        method: "POST"
    })
        .then(res => res.json().then(data => ({ ok: res.ok, data })))
        .then(({ ok, data }) => {
            if (status) {
                const rules = data.removed_firewall_rules || [];
                status.textContent = ok
                    ? `${data.message || "IP removed"}${rules.length ? `: ${rules.join(", ")}` : ""}`
                    : (data.message || "Remove failed");
            }
            loadIpLists();
            loadFirewall();
            loadAlerts();
        })
        .catch(() => {
            if (status) status.textContent = "Remove failed. Check backend logs.";
        });
}

function updateField(id, value) {
    const element = document.getElementById(id);
    if (element) element.innerText = value;
}

function setPanels(ids, html) {
    ids.forEach(id => {
        const panel = document.getElementById(id);
        if (panel) panel.innerHTML = html;
    });
}

function formatTime(value) {
    if (!value) return "";

    try {
        return new Date(value).toLocaleString();
    } catch {
        return value;
    }
}

function pct(value) {
    if (typeof value !== "number") return "0%";
    return `${Math.round(value * 100)}%`;
}

function escapeHtml(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}

function csvCell(value) {
    return `"${String(value ?? "").replaceAll('"', '""')}"`;
}

function formatEndpoint(ip, domain) {
    const escapedIp = escapeHtml(ip || "Unknown");
    const cleanDomain = String(domain || "").trim();

    if (!cleanDomain || cleanDomain === ip) {
        return escapedIp;
    }

    return `${escapedIp} <small class="text-info">(${escapeHtml(cleanDomain)})</small>`;
}

function sourceBadge(engine) {
    const badgeClass = {
        REAL: "bg-success",
        ML: "bg-info text-dark",
        BEHAVIOR: "bg-warning text-dark",
        PCAP: "bg-primary",
        "PCAP-BEHAVIOR": "bg-primary",
        "PCAP-ML": "bg-info text-dark",
        SIMULATION: "bg-secondary",
        TEST: "bg-secondary",
        IOC: "bg-danger"
    }[engine] || "bg-light text-dark";

    return `<span class="badge ${badgeClass}">${escapeHtml(engine)}</span>`;
}

function statusBadge(status) {
    const value = String(status || "NEW").toUpperCase();
    const badgeClass = {
        NEW: "bg-info text-dark",
        ACKNOWLEDGED: "bg-primary",
        INVESTIGATING: "bg-warning text-dark",
        RESOLVED: "bg-success",
        FALSE_POSITIVE: "bg-secondary"
    }[value] || "bg-light text-dark";

    return `<span class="badge ${badgeClass}">${escapeHtml(value)}</span>`;
}

function riskBadgeClass(riskLevel) {
    return {
        CRITICAL: "bg-danger",
        HIGH: "bg-danger",
        MEDIUM: "bg-warning text-dark",
        LOW: "bg-success"
    }[String(riskLevel || "").toUpperCase()] || "bg-secondary";
}

function showNotification(message) {
    if (Notification.permission === "granted") {
        new Notification("ThreatShark AI", { body: message });
    }
}

if (Notification.permission !== "granted") {
    Notification.requestPermission();
}
