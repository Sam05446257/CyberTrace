from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_report(record: dict[str, Any]) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"CyberTrace Investigation {record['id']}",
        author="CyberTrace",
    )
    styles = getSampleStyleSheet()
    story = [
        Paragraph("CyberTrace", styles["Title"]),
        Paragraph("Digital Footprint Investigation Report", styles["Heading2"]),
        Spacer(1, 10),
        Paragraph(f"Investigation ID: CT-{record['id']:06d}", styles["Normal"]),
        Paragraph(f"Type: {record['investigation_type'].title()}", styles["Normal"]),
        Paragraph(f"Target: {_safe(record['target'])}", styles["Normal"]),
        Paragraph(f"Date (UTC): {_safe(record['created_at'])}", styles["Normal"]),
        Paragraph(f"Status: {_safe(record['status'])}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Summary", styles["Heading2"]),
        Paragraph(_safe(record["summary"]), styles["BodyText"]),
    ]
    results = record.get("results", {})
    if results.get("records"):
        story.extend(_dns_section(results["records"], styles))
    if results.get("rdap"):
        rdap = results["rdap"]
        story.extend(
            [
                Paragraph("Domain registration (RDAP)", styles["Heading2"]),
                Paragraph(f"Registrar: {_safe(rdap.get('registrar', 'Not disclosed'))}", styles["BodyText"]),
                Paragraph(f"Status: {_safe(', '.join(rdap.get('status', [])) or 'Not disclosed')}", styles["BodyText"]),
                Paragraph(f"Nameservers: {_safe(', '.join(rdap.get('nameservers', [])) or 'Not disclosed')}", styles["BodyText"]),
            ]
        )
        if rdap.get("events"):
            story.append(Paragraph(f"Events: {_safe('; '.join(f'{key}: {value}' for key, value in rdap['events'].items()))}", styles["BodyText"]))
    if results.get("results") and record["investigation_type"] == "subdomains":
        story.extend([Paragraph("User-supplied subdomain checks", styles["Heading2"])])
        story.extend(_table(
            [["Name", "Status", "Addresses"]] + [
                [item["name"], item["status"], ", ".join(item["addresses"]) or "—"]
                for item in results["results"]
            ]
        ))
    if "score" in results:
        story.extend(
            [
                Paragraph("Risk assessment", styles["Heading2"]),
                Paragraph(f"Score: {results['score']}/100 — {_safe(results['level'])}", styles["BodyText"]),
            ]
        )
        for item in results.get("findings", []):
            story.extend([
                Paragraph(_safe(item["title"]) + f" ({_safe(item['severity'])})", styles["Heading3"]),
                Paragraph(_safe(item["detail"]), styles["BodyText"]),
                Paragraph("Recommendation: " + _safe(item["recommendation"]), styles["BodyText"]),
            ])
        story.append(Paragraph(_safe(results.get("limitations", "")), styles["Italic"]))
    story.extend(
        [
            Spacer(1, 14),
            Paragraph("Sources and limitations", styles["Heading2"]),
            Paragraph(
                "Sources: public DNS responses and RDAP (where available); for risk reports, a single "
                "bounded HTTPS request to the supplied hostname. Data may be incomplete, cached, or "
                "unavailable. This report is not proof of compromise or a comprehensive audit.",
                styles["BodyText"],
            ),
        ]
    )
    document.build(story)
    return output.getvalue()


def _dns_section(records: dict[str, list[str]], styles: Any) -> list[Any]:
    story = [Paragraph("DNS findings", styles["Heading2"])]
    data = [["Type", "Records"]]
    for record_type, values in records.items():
        data.append([record_type, Paragraph("<br/>".join(_safe(v) for v in values) or "No record observed", styles["BodyText"])])
    story.extend(_table(data))
    return story


def _table(data: list[list[Any]]) -> list[Any]:
    table = Table(data, repeatRows=1, colWidths=[1.25 * inch, 5.6 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12283f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#bcc9d6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    return [table, Spacer(1, 10)]


def _safe(value: Any) -> str:
    return (
        str(value)
        .encode("latin-1", errors="replace")
        .decode("latin-1")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
