from datetime import datetime, timezone
from io import BytesIO

from pypdf import PdfReader

from app import db
from app.models import Alert, Device


def test_pdf_report_export_returns_valid_pdf(app):
    client = app.test_client()

    response = client.get("/api/reports/export/pdf")

    assert response.status_code == 200
    assert response.mimetype == "application/pdf"

    assert "attachment" in response.headers["Content-Disposition"]
    assert "RAMAH-NETWATCH-Security-Report.pdf" in (
        response.headers["Content-Disposition"]
    )

    reader = PdfReader(BytesIO(response.data))

    assert len(reader.pages) >= 1

    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in reader.pages
    )

    assert "RAMAH-NETWATCH" in pdf_text
    assert "NETWORK SECURITY REPORT" in pdf_text
    assert "Network Inventory" in pdf_text
    assert "Security Overview" in pdf_text
    assert "Recent Security Incidents" in pdf_text


def test_pdf_report_export_includes_existing_data(app):
    now = datetime.now(timezone.utc)

    with app.app_context():
        device = Device(
            ip_address="192.168.1.50",
            hostname="test-device",
            status="online",
        )

        alert = Alert(
            alert_type="PDF_EXPORT_TEST",
            severity="HIGH",
            source_ip="192.168.1.10",
            destination_ip="192.168.1.50",
            description="PDF export test incident.",
            details={},
            status="new",
            first_detected=now,
            last_detected=now,
        )

        db.session.add_all([device, alert])
        db.session.commit()

    client = app.test_client()

    response = client.get("/api/reports/export/pdf")

    assert response.status_code == 200

    reader = PdfReader(BytesIO(response.data))

    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in reader.pages
    )

    assert "PDF_EXPORT_TEST" in pdf_text
    assert "192.168.1.10" in pdf_text
    assert "PDF export test incident." in pdf_text
