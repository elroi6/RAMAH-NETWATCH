from datetime import datetime, timezone

from app import db
from app.models import Alert, Device


def create_device(ip_address, status="online"):
    device = Device(
        ip_address=ip_address,
        hostname=f"device-{ip_address}",
        status=status,
    )

    db.session.add(device)
    db.session.commit()

    return device


def create_alert(severity, status="new"):
    alert = Alert(
        alert_type="TEST_ALERT",
        severity=severity,
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        description="Test alert.",
        details={},
        status=status,
        first_detected=datetime.now(timezone.utc),
        last_detected=datetime.now(timezone.utc),
    )

    db.session.add(alert)
    db.session.commit()

    return alert


def test_report_summary_empty(app, monkeypatch):
    monkeypatch.setattr(
        "app.services.report_generator.get_current_network",
        lambda: None,
    )

    client = app.test_client()
    response = client.get("/api/reports/summary")

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True

    report = data["report"]

    assert report["inventory"]["total_devices"] == 0
    assert report["inventory"]["by_network_scope"] == {
        "current": 0,
        "historical": 0,
        "unknown": 0,
    }

    assert report["security"]["total_alerts"] == 0
    assert report["security"]["recent_alerts"] == []


def test_report_inventory_network_scope(app, monkeypatch):
    import ipaddress

    monkeypatch.setattr(
        "app.services.report_generator.get_current_network",
        lambda: ipaddress.ip_network("192.168.1.0/24"),
    )

    with app.app_context():
        create_device("192.168.1.10", "online")
        create_device("10.0.0.10", "offline")
        create_device("invalid-ip", "unknown")

    client = app.test_client()
    response = client.get("/api/reports/summary")

    assert response.status_code == 200

    inventory = response.get_json()["report"]["inventory"]

    assert inventory["total_devices"] == 3
    assert inventory["by_network_scope"] == {
        "current": 1,
        "historical": 1,
        "unknown": 1,
    }

    assert inventory["by_status"] == {
        "online": 1,
        "offline": 1,
        "unknown": 1,
    }


def test_report_security_statistics(app):
    with app.app_context():
        create_alert("HIGH", "new")
        create_alert("CRITICAL", "acknowledged")
        create_alert("MEDIUM", "resolved")
        create_alert("HIGH", "resolved")

    client = app.test_client()
    response = client.get("/api/reports/summary")

    assert response.status_code == 200

    security = response.get_json()["report"]["security"]

    assert security["total_alerts"] == 4

    assert security["by_severity"] == {
        "LOW": 0,
        "MEDIUM": 1,
        "HIGH": 2,
        "CRITICAL": 1,
    }

    assert security["by_status"] == {
        "new": 1,
        "acknowledged": 1,
        "resolved": 2,
    }


def test_report_includes_recent_alerts(app):
    with app.app_context():
        create_alert("HIGH", "new")
        create_alert("MEDIUM", "resolved")

    client = app.test_client()
    response = client.get("/api/reports/summary")

    assert response.status_code == 200

    security = response.get_json()["report"]["security"]

    assert len(security["recent_alerts"]) == 2
    assert all(
        alert["alert_type"] == "TEST_ALERT"
        for alert in security["recent_alerts"]
    )
