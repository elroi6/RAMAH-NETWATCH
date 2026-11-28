
from app import db
from app.models import Alert


def test_alert_creation(app):
    with app.app_context():
        alert = Alert(
            alert_type="POSSIBLE_PORT_SCAN",
            severity="HIGH",
            source_ip="192.168.1.50",
            destination_ip="192.168.1.10",
            description="Possible TCP SYN port scan detected.",
            details={
                "unique_ports": 15,
                "time_window": 10,
            },
        )

        db.session.add(alert)
        db.session.commit()

        saved_alert = db.session.get(Alert, alert.id)

        assert saved_alert is not None
        assert saved_alert.alert_type == "POSSIBLE_PORT_SCAN"
        assert saved_alert.severity == "HIGH"
        assert saved_alert.source_ip == "192.168.1.50"
        assert saved_alert.destination_ip == "192.168.1.10"
        assert saved_alert.description == (
            "Possible TCP SYN port scan detected."
        )
        assert saved_alert.details["unique_ports"] == 15
        assert saved_alert.status == "new"


def test_alert_default_values(app):
    with app.app_context():
        alert = Alert(
            alert_type="UNKNOWN_DEVICE",
            severity="MEDIUM",
            description="Unknown device detected.",
        )

        db.session.add(alert)
        db.session.commit()

        assert alert.status == "new"
        assert alert.details == {}
        assert alert.first_detected is not None
        assert alert.last_detected is not None
        assert alert.acknowledged_at is None
        assert alert.resolved_at is None


def test_alert_to_dict(app):
    with app.app_context():
        alert = Alert(
            alert_type="ARP_IP_MAC_CONFLICT",
            severity="HIGH",
            source_ip="192.168.1.25",
            description="Conflicting MAC addresses detected.",
            details={
                "conflicting_macs": [
                    "aa:bb:cc:dd:ee:01",
                    "aa:bb:cc:dd:ee:02",
                ],
            },
        )

        db.session.add(alert)
        db.session.commit()

        data = alert.to_dict()

        assert data["id"] == alert.id
        assert data["alert_type"] == "ARP_IP_MAC_CONFLICT"
        assert data["severity"] == "HIGH"
        assert data["source_ip"] == "192.168.1.25"
        assert data["status"] == "new"
        assert isinstance(data["first_detected"], str)
        assert isinstance(data["last_detected"], str)
        assert data["acknowledged_at"] is None
        assert data["resolved_at"] is None
        assert len(data["details"]["conflicting_macs"]) == 2
