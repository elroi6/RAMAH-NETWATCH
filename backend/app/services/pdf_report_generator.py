from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)

from app.services.report_generator import generate_report_summary


NAVY = colors.HexColor("#080F20")
BLUE = colors.HexColor("#087CFF")
CYAN = colors.HexColor("#00C8FF")
LIGHT = colors.HexColor("#EEF4FC")
TEXT = colors.HexColor("#263449")
MUTED = colors.HexColor("#64748B")


def build_pdf_report():
    report = generate_report_summary()

    inventory = report["inventory"]
    security = report["security"]

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title="RAMAH-NETWATCH Security Report",
        author="RAMAH TECHNOLOGIES",
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=21,
        leading=27,
        textColor=NAVY,
        alignment=TA_CENTER,
        spaceAfter=5,
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=MUTED,
        alignment=TA_CENTER,
        spaceAfter=15,
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=BLUE,
        spaceBefore=13,
        spaceAfter=8,
    ))

    styles.add(ParagraphStyle(
        name="SmallCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=TEXT,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="SmallCellHeader",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=colors.white,
    ))

    story = []

    generated_at = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    story.append(Paragraph(
        "RAMAH-NETWATCH",
        styles["ReportTitle"],
    ))

    story.append(Paragraph(
        "NETWORK SECURITY REPORT",
        styles["ReportSubtitle"],
    ))

    story.append(Paragraph(
        f"<b>Generated:</b> {generated_at}",
        styles["Normal"],
    ))

    story.append(Paragraph(
        "<b>Platform:</b> RAMAH TECHNOLOGIES",
        styles["Normal"],
    ))

    story.append(Spacer(1, 10))

    def make_table(rows, widths):
        table = Table(
            rows,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT",
        )

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D7E1EF")),
            ("BACKGROUND", (0, 1), (-1, -1), colors.white),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                LIGHT,
            ]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))

        return table

    def cell(value):
        return Paragraph(
            escape(str(value if value is not None else "Unknown")),
            styles["SmallCell"],
        )

    header = lambda value: Paragraph(
        escape(value),
        styles["SmallCellHeader"],
    )

    # Network inventory
    story.append(Paragraph(
        "1. Network Inventory",
        styles["SectionHeading"],
    ))

    inventory_rows = [
        [header("METRIC"), header("COUNT")],
        [cell("Total devices"), cell(inventory["total_devices"])],
        [
            cell("Current network devices"),
            cell(inventory["by_network_scope"]["current"]),
        ],
        [
            cell("Historical devices"),
            cell(inventory["by_network_scope"]["historical"]),
        ],
        [
            cell("Unknown network scope"),
            cell(inventory["by_network_scope"]["unknown"]),
        ],
        [
            cell("Online devices"),
            cell(inventory["by_status"]["online"]),
        ],
        [
            cell("Offline devices"),
            cell(inventory["by_status"]["offline"]),
        ],
        [
            cell("Unknown device status"),
            cell(inventory["by_status"]["unknown"]),
        ],
    ]

    story.append(make_table(
        inventory_rows,
        [125 * mm, 45 * mm],
    ))

    # Security overview
    story.append(Paragraph(
        "2. Security Overview",
        styles["SectionHeading"],
    ))

    security_rows = [
        [header("METRIC"), header("COUNT")],
        [cell("Total alerts"), cell(security["total_alerts"])],
        [
            cell("Critical severity"),
            cell(security["by_severity"]["CRITICAL"]),
        ],
        [
            cell("High severity"),
            cell(security["by_severity"]["HIGH"]),
        ],
        [
            cell("Medium severity"),
            cell(security["by_severity"]["MEDIUM"]),
        ],
        [
            cell("Low severity"),
            cell(security["by_severity"]["LOW"]),
        ],
        [
            cell("New alerts"),
            cell(security["by_status"]["new"]),
        ],
        [
            cell("Acknowledged alerts"),
            cell(security["by_status"]["acknowledged"]),
        ],
        [
            cell("Resolved alerts"),
            cell(security["by_status"]["resolved"]),
        ],
    ]

    story.append(make_table(
        security_rows,
        [125 * mm, 45 * mm],
    ))

    # Recent incidents
    story.append(Paragraph(
        "3. Recent Security Incidents",
        styles["SectionHeading"],
    ))

    recent_alerts = security["recent_alerts"]

    if recent_alerts:
        incident_rows = [[
            header("ALERT TYPE"),
            header("SEVERITY"),
            header("SOURCE IP"),
            header("STATUS"),
            header("LAST DETECTED"),
        ]]

        for alert in recent_alerts:
            detected = alert.get("last_detected") or "Unknown"

            incident_rows.append([
                cell(alert.get("alert_type")),
                cell(alert.get("severity")),
                cell(alert.get("source_ip")),
                cell(alert.get("status")),
                cell(detected.replace("T", " ")),
            ])

        story.append(make_table(
            incident_rows,
            [42 * mm, 25 * mm, 30 * mm, 25 * mm, 48 * mm],
        ))

        story.append(Spacer(1, 5))

        for alert in recent_alerts:
            description = escape(
                str(alert.get("description") or "No description")
            )

            story.append(Paragraph(
                f"<b>#{alert['id']} {escape(str(alert.get('alert_type', 'Unknown')))}</b>: "
                f"{description}",
                styles["SmallCell"],
            ))

            story.append(Spacer(1, 4))

    else:
        story.append(Paragraph(
            "No security incidents have been recorded.",
            styles["Normal"],
        ))

    story.append(Spacer(1, 18))

    story.append(Paragraph(
        "RAMAH TECHNOLOGIES | BUILD SMART. STAY SECURE.",
        ParagraphStyle(
            name="ReportFooter",
            parent=styles["Normal"],
            fontSize=8,
            textColor=BLUE,
            alignment=TA_CENTER,
        ),
    ))

    def add_page_number(canvas, doc):
        canvas.saveState()

        canvas.setStrokeColor(colors.HexColor("#D7E1EF"))
        canvas.line(
            17 * mm,
            13 * mm,
            A4[0] - 17 * mm,
            13 * mm,
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)

        canvas.drawString(
            17 * mm,
            8 * mm,
            "RAMAH-NETWATCH | CONFIDENTIAL",
        )

        canvas.drawRightString(
            A4[0] - 17 * mm,
            8 * mm,
            f"Page {doc.page}",
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    buffer.seek(0)

    return buffer
