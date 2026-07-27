from datetime import datetime
import io

from alert_store import get_incidents, get_summary, list_alerts
from domain_monitor import domain_summary, load_domain_events
from live_stats import get_stats
from soc_controls import get_ip_list


def _pdf_escape(value):
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _wrap_text(text, width=92):
    words = str(text or "").split()
    lines = []
    current = ""

    for word in words:
        candidate = f"{current} {word}".strip()

        if len(candidate) <= width:
            current = candidate
        else:
            if current:
                lines.append(current)
            current = word[:width]

    if current:
        lines.append(current)

    return lines or [""]


def _build_basic_pdf(title, sections):
    pages = []
    current_page = []

    def add_line(text="", size=10):
        nonlocal current_page

        current_page.append((text, size))

        if len(current_page) >= 44:
            pages.append(current_page)
            current_page = []

    add_line("ThreatShark AI SOC Operations Report", 18)
    add_line(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 10)
    add_line("Analyst: ThreatShark Console", 10)
    add_line("")

    for section_title, lines in sections:
        add_line(section_title, 14)
        add_line("-" * min(len(section_title), 80), 10)

        for line in lines:
            for wrapped in _wrap_text(line):
                add_line(wrapped, 9)

        add_line("")

    if current_page:
        pages.append(current_page)

    objects = []
    page_refs = []

    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    objects.append("<< /Type /Pages /Kids [] /Count 0 >>")
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for page_number, page_lines in enumerate(pages, start=1):
        content_lines = ["BT", "/F1 10 Tf", "50 750 Td"]

        for index, (text, size) in enumerate(page_lines):
            leading = 22 if index == 0 else 14
            content_lines.append(f"/F1 {size} Tf")
            content_lines.append(f"0 -{leading} Td ({_pdf_escape(text)}) Tj")

        content_lines.append("ET")
        stream = "\n".join(content_lines)
        content_obj = (
            f"<< /Length {len(stream.encode('latin-1', errors='replace'))} >>\n"
            f"stream\n{stream}\nendstream"
        )

        content_obj_number = len(objects) + 1
        objects.append(content_obj)
        page_obj_number = len(objects) + 1
        objects.append(
            "<< /Type /Page /Parent 2 0 R "
            "/MediaBox [0 0 612 792] "
            "/Resources << /Font << /F1 3 0 R >> >> "
            f"/Contents {content_obj_number} 0 R >>"
        )
        page_refs.append(f"{page_obj_number} 0 R")

    objects[1] = (
        f"<< /Type /Pages /Kids [{' '.join(page_refs)}] "
        f"/Count {len(page_refs)} >>"
    )

    pdf = "%PDF-1.4\n"
    offsets = [0]

    for index, obj in enumerate(objects, start=1):
        offsets.append(len(pdf.encode("latin-1", errors="replace")))
        pdf += f"{index} 0 obj\n{obj}\nendobj\n"

    xref_offset = len(pdf.encode("latin-1", errors="replace"))
    pdf += f"xref\n0 {len(objects) + 1}\n"
    pdf += "0000000000 65535 f \n"

    for offset in offsets[1:]:
        pdf += f"{offset:010d} 00000 n \n"

    pdf += (
        "trailer\n"
        f"<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        "startxref\n"
        f"{xref_offset}\n"
        "%%EOF\n"
    )

    return pdf.encode("latin-1", errors="replace")


def _table_rows(rows, fields, limit=12):
    output = []

    for row in rows[:limit]:
        output.append([str(row.get(field, ""))[:70] for field in fields])

    return output


def _numbered_canvas(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColorRGB(0.35, 0.42, 0.52)
    canvas.drawRightString(560, 24, f"Page {doc.page}")
    canvas.drawString(36, 24, "ThreatShark AI SOC Report")
    canvas.restoreState()


def _recommendations(summary, firewall_blocks, top_domains):
    severity = summary.get("severity", {})
    recommendations = []

    if severity.get("CRITICAL", 0):
        recommendations.append(
            "Prioritize critical alerts, validate source ownership, and confirm containment."
        )

    if firewall_blocks:
        recommendations.append(
            "Review firewall block entries and keep analyst notes for every containment action."
        )

    if top_domains:
        recommendations.append(
            "Review top accessed domains for business relevance and investigate unknown domains."
        )

    recommendations.append(
        "Run live capture as Administrator so automated Windows Firewall response can execute."
    )
    recommendations.append(
        "Retrain and validate the model after collecting representative traffic from the lab."
    )

    return recommendations


def build_incident_report_text():
    summary = get_summary()
    alerts = list_alerts(limit=25)
    incidents = get_incidents(limit=10)
    top_domains = domain_summary(10)

    lines = [
        "ThreatShark AI SOC Incident Report",
        f"Generated: {datetime.now().isoformat(timespec='seconds')}",
        "",
        f"Total alerts: {summary.get('total', 0)}",
        f"Severity counts: {summary.get('severity', {})}",
        f"Top domains: {top_domains}",
        "",
        "Top incidents:",
    ]

    for incident in incidents:
        lines.append(
            f"- {incident['incident_id']} | {incident['threat']} | "
            f"{incident['source_ip']} | alerts={incident['alert_count']}"
        )

    lines.extend(["", "Recent alerts:"])

    for alert in alerts:
        lines.append(
            f"- #{alert['id']} {alert['timestamp']} {alert['severity']} "
            f"{alert['threat']} {alert['source_ip']} -> {alert['destination_ip']} "
            f"{alert['basis']}"
        )

    return "\n".join(lines)


def build_pdf_response():
    summary = get_summary()
    stats = get_stats()
    alerts = list_alerts(limit=50)
    incidents = get_incidents(limit=20)
    blocked = get_ip_list("block")
    allowed = get_ip_list("allow")
    top_domains = domain_summary(10)
    domain_events = load_domain_events(limit=30)
    severity = summary.get("severity", {})

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import (
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=42,
            bottomMargin=42,
            title="ThreatShark AI SOC Report",
        )
        styles = getSampleStyleSheet()
        story = []

        def heading(text):
            story.append(Paragraph(text, styles["Heading2"]))
            story.append(Spacer(1, 8))

        def add_table(headers, rows, widths=None):
            table = Table([headers] + rows, colWidths=widths, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef2f7")]),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 14))

        story.append(Paragraph("ThreatShark AI", styles["Title"]))
        story.append(Paragraph("SOC Operations Report", styles["Heading1"]))
        story.append(Spacer(1, 14))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
        story.append(Paragraph("Analyst: ThreatShark Console", styles["Normal"]))
        story.append(PageBreak())

        heading("Executive Summary")
        add_table(
            ["Metric", "Value"],
            [
                ["Total events analyzed", str(stats.get("total_packets", 0))],
                ["Threats detected", str(summary.get("total", 0))],
                ["Critical alerts", str(severity.get("CRITICAL", 0))],
                ["Firewall blocks", str(len(blocked))],
                ["Top visited domains", ", ".join(row["domain"] for row in top_domains[:5]) or "None"],
            ],
            [220, 300],
        )

        heading("Threat Analysis")
        add_table(
            ["Severity", "Count"],
            [[key, str(value)] for key, value in severity.items()] or [["None", "0"]],
            [220, 100],
        )
        add_table(
            ["Threat", "Count"],
            _table_rows(summary.get("threats", []), ["threat", "count"]) or [["None", "0"]],
            [260, 80],
        )

        heading("MITRE ATT&CK Mapping")
        add_table(
            ["Technique", "Name", "Count"],
            _table_rows(summary.get("mitre", []), ["mitre_id", "mitre_name", "count"]) or [["N/A", "No MITRE hits", "0"]],
            [90, 310, 60],
        )

        heading("Network Traffic Analysis")
        add_table(
            ["Metric", "Value"],
            [
                ["TCP packets", str(stats.get("tcp", 0))],
                ["UDP packets", str(stats.get("udp", 0))],
                ["ICMP packets", str(stats.get("icmp", 0))],
                ["Packets per second", str(stats.get("pps", 0))],
                ["Unique source IPs", str(stats.get("unique_ips", 0))],
            ],
            [220, 120],
        )
        add_table(
            ["Source IP", "Count"],
            [[key, str(value)] for key, value in stats.get("top_sources", {}).items()] or [["None", "0"]],
            [260, 80],
        )

        heading("Firewall Activity")
        add_table(
            ["Action", "IP", "Reason"],
            [["Block", row.get("ip", ""), row.get("reason", "")] for row in blocked[:12]]
            + [["Allow", row.get("ip", ""), row.get("reason", "")] for row in allowed[:8]]
            or [["None", "", "No firewall activity"]],
            [70, 130, 310],
        )

        heading("Domain Intelligence")
        add_table(
            ["Domain", "Count"],
            _table_rows(top_domains, ["domain", "count"]) or [["None", "0"]],
            [330, 80],
        )
        add_table(
            ["Time", "Domain", "Evidence"],
            _table_rows(domain_events, ["timestamp", "domain", "evidence"]) or [["", "None", "No domain events"]],
            [135, 240, 120],
        )

        heading("Recommendations")
        for item in _recommendations(summary, blocked, top_domains):
            story.append(Paragraph(f"- {item}", styles["Normal"]))
        story.append(Spacer(1, 14))

        heading("Appendix: Recent Alerts")
        add_table(
            ["Time", "Severity", "Threat", "Source", "Destination"],
            _table_rows(alerts, ["timestamp", "severity", "threat", "source_ip", "destination_ip"]),
            [110, 60, 90, 115, 115],
        )

        heading("Appendix: Incidents")
        add_table(
            ["Incident", "Threat", "Source", "Alerts", "MITRE"],
            _table_rows(incidents, ["incident_id", "threat", "source_ip", "alert_count", "mitre_ids"]),
            [135, 90, 110, 55, 100],
        )

        doc.build(story, onFirstPage=_numbered_canvas, onLaterPages=_numbered_canvas)
        buffer.seek(0)
        return buffer.getvalue(), "application/pdf", "threatshark_soc_report.pdf"

    except Exception:
        sections = [
            (
                "Executive Summary",
                [
                    f"Total events analyzed: {stats.get('total_packets', 0)}",
                    f"Threats detected: {summary.get('total', 0)}",
                    f"Critical alerts: {severity.get('CRITICAL', 0)}",
                    f"Firewall blocks: {len(blocked)}",
                    "Top visited domains: "
                    + (", ".join(row["domain"] for row in top_domains[:5]) or "None"),
                ],
            ),
            (
                "Threat Analysis",
                [f"{key}: {value}" for key, value in severity.items()]
                + [
                    f"{row.get('threat')}: {row.get('count')}"
                    for row in summary.get("threats", [])
                ]
                or ["No threats recorded."],
            ),
            (
                "MITRE ATT&CK Mapping",
                [
                    f"{row.get('mitre_id')} - {row.get('mitre_name')} ({row.get('count')})"
                    for row in summary.get("mitre", [])
                ]
                or ["No MITRE techniques recorded."],
            ),
            (
                "Network Traffic Analysis",
                [
                    f"TCP packets: {stats.get('tcp', 0)}",
                    f"UDP packets: {stats.get('udp', 0)}",
                    f"ICMP packets: {stats.get('icmp', 0)}",
                    f"Packets/sec: {stats.get('pps', 0)}",
                    f"Unique source IPs: {stats.get('unique_ips', 0)}",
                ],
            ),
            (
                "Firewall Activity",
                [
                    f"BLOCK {row.get('ip')} - {row.get('reason', '')}"
                    for row in blocked
                ]
                + [
                    f"ALLOW {row.get('ip')} - {row.get('reason', '')}"
                    for row in allowed
                ]
                or ["No firewall activity recorded."],
            ),
            (
                "Domain Intelligence",
                [
                    f"{row.get('domain')} - {row.get('count')} hits"
                    for row in top_domains
                ]
                or ["No domain activity recorded."],
            ),
            (
                "Recommendations",
                _recommendations(summary, blocked, top_domains),
            ),
            (
                "Appendix: Recent Alerts",
                [
                    f"#{alert.get('id')} {alert.get('timestamp')} "
                    f"{alert.get('severity')} {alert.get('threat')} "
                    f"{alert.get('source_ip')} -> {alert.get('destination_ip')} "
                    f"{alert.get('basis')}"
                    for alert in alerts[:25]
                ]
                or ["No alerts recorded."],
            ),
            (
                "Appendix: Recent Domain Events",
                [
                    f"{event.get('timestamp')} {event.get('domain')} "
                    f"{event.get('evidence')}"
                    for event in domain_events[:25]
                ]
                or ["No domain events recorded."],
            ),
        ]

        return (
            _build_basic_pdf("ThreatShark AI SOC Operations Report", sections),
            "application/pdf",
            "threatshark_soc_report.pdf",
        )
