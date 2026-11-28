
import pytest

from app import db
from app.models import Alert


def create_test_alert(
    alert_type,
    severity,
    status="new",
    source_ip="192.168.1.10",
    destination_ip="192.168.1.20",
):
    alert = Alert(
        alert_type=alert_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        description=f"{alert_type} detected.",
        details={},
        status=status,
    )

    db.session.add(alert)
    db.session.commit()

    return alert


def test_get_alerts_empty(app):
    client = app.test_client()

    response = client.get("/api/alerts")

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["count"] == 0
    assert data["total"] == 0
    assert data["alerts"] == []


def test_get_alerts(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
        )

    client = app.test_client()
    response = client.get("/api/alerts")

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["count"] == 2
    assert data["total"] == 2
    assert len(data["alerts"]) == 2


def test_get_alerts_filters_by_severity(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
        )

    client = app.test_client()
    response = client.get("/api/alerts?severity=HIGH")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["severity"] == "HIGH"


def test_get_alerts_severity_is_case_insensitive(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )

    client = app.test_client()
    response = client.get("/api/alerts?severity=high")

    assert response.status_code == 200

    assert response.get_json()["total"] == 1


def test_get_alerts_filters_by_status(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="new",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
            status="resolved",
        )

    client = app.test_client()
    response = client.get("/api/alerts?status=resolved")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["status"] == "resolved"


def test_get_alerts_combined_filters(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="new",
        )

        create_test_alert(
            "ARP_IP_MAC_CONFLICT",
            "HIGH",
            status="resolved",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
            status="new",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?severity=HIGH&status=new"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["severity"] == "HIGH"
    assert data["alerts"][0]["status"] == "new"


def test_get_alerts_search_by_alert_type(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?search=PORT_SCAN"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["alert_type"] == "POSSIBLE_PORT_SCAN"


def test_get_alerts_search_by_source_ip(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            source_ip="192.168.1.50",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
            source_ip="192.168.1.60",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?search=192.168.1.50"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["source_ip"] == "192.168.1.50"


def test_get_alerts_search_by_destination_ip(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            destination_ip="10.0.0.50",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
            destination_ip="10.0.0.60",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?search=10.0.0.50"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["destination_ip"] == "10.0.0.50"


def test_get_alerts_search_is_case_insensitive(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?search=possible_port_scan"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["alert_type"] == "POSSIBLE_PORT_SCAN"


def test_get_alerts_search_combined_with_filters(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="new",
            source_ip="192.168.1.50",
        )

        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "MEDIUM",
            status="resolved",
            source_ip="192.168.1.60",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "HIGH",
            status="new",
            source_ip="192.168.1.70",
        )

    client = app.test_client()

    response = client.get(
        "/api/alerts?search=PORT_SCAN&severity=HIGH&status=new"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total"] == 1
    assert data["alerts"][0]["alert_type"] == "POSSIBLE_PORT_SCAN"
    assert data["alerts"][0]["severity"] == "HIGH"
    assert data["alerts"][0]["status"] == "new"


def test_get_alerts_pagination(app):
    with app.app_context():
        for number in range(5):
            create_test_alert(
                f"TEST_ALERT_{number}",
                "MEDIUM",
            )

    client = app.test_client()

    response = client.get(
        "/api/alerts?page=1&per_page=2"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["count"] == 2
    assert data["total"] == 5
    assert data["page"] == 1
    assert data["per_page"] == 2
    assert data["pages"] == 3


def test_get_alerts_second_page(app):
    with app.app_context():
        for number in range(5):
            create_test_alert(
                f"TEST_ALERT_{number}",
                "MEDIUM",
            )

    client = app.test_client()

    response = client.get(
        "/api/alerts?page=2&per_page=2"
    )

    data = response.get_json()

    assert response.status_code == 200
    assert data["count"] == 2
    assert data["page"] == 2


def test_get_alerts_invalid_severity(app):
    client = app.test_client()

    response = client.get(
        "/api/alerts?severity=UNKNOWN"
    )

    assert response.status_code == 400
    assert response.get_json()["success"] is False


def test_get_alerts_invalid_status(app):
    client = app.test_client()

    response = client.get(
        "/api/alerts?status=pending"
    )

    assert response.status_code == 400
    assert response.get_json()["success"] is False


@pytest.mark.parametrize(
    "page",
    [
        "0",
        "-1",
        "abc",
        "1.5",
    ],
)
def test_get_alerts_invalid_page(app, page):
    client = app.test_client()

    response = client.get(
        f"/api/alerts?page={page}"
    )

    assert response.status_code == 400


@pytest.mark.parametrize(
    "per_page",
    [
        "0",
        "-1",
        "abc",
        "1.5",
        "101",
    ],
)
def test_get_alerts_invalid_per_page(app, per_page):
    client = app.test_client()

    response = client.get(
        f"/api/alerts?per_page={per_page}"
    )

    assert response.status_code == 400


def test_get_single_alert(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            source_ip="192.168.1.25",
        )

        alert_id = alert.id

    client = app.test_client()
    response = client.get(
        f"/api/alerts/{alert_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["alert"]["id"] == alert_id
    assert data["alert"]["alert_type"] == "POSSIBLE_PORT_SCAN"
    assert data["alert"]["severity"] == "HIGH"
    assert data["alert"]["source_ip"] == "192.168.1.25"


def test_get_nonexistent_alert(app):
    client = app.test_client()

    response = client.get("/api/alerts/99999")

    assert response.status_code == 404

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Alert not found."


def test_acknowledge_alert_successfully(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["alert"]["id"] == alert_id
    assert data["alert"]["status"] == "acknowledged"
    assert data["alert"]["acknowledged_at"] is not None


def test_acknowledge_alert_persists_timestamp(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 200

    timestamp = response.get_json()["alert"]["acknowledged_at"]

    with app.app_context():
        saved_alert = db.session.get(Alert, alert_id)

        assert saved_alert.status == "acknowledged"
        assert saved_alert.acknowledged_at is not None
        assert saved_alert.acknowledged_at.isoformat() == timestamp


def test_acknowledge_nonexistent_alert(app):
    client = app.test_client()

    response = client.patch(
        "/api/alerts/99999/acknowledge"
    )

    assert response.status_code == 404

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Alert not found."


def test_acknowledge_already_acknowledged_alert(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="acknowledged",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 409

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Alert has already been acknowledged."


def test_acknowledge_resolved_alert(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="resolved",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/acknowledge"
    )

    assert response.status_code == 409

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Resolved alerts cannot be acknowledged."


def test_resolve_new_alert_successfully(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["alert"]["id"] == alert_id
    assert data["alert"]["status"] == "resolved"
    assert data["alert"]["resolved_at"] is not None


def test_resolve_acknowledged_alert_successfully(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="acknowledged",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["alert"]["status"] == "resolved"
    assert data["alert"]["resolved_at"] is not None


def test_resolve_alert_persists_timestamp(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 200

    timestamp = response.get_json()["alert"]["resolved_at"]

    with app.app_context():
        saved_alert = db.session.get(Alert, alert_id)

        assert saved_alert.status == "resolved"
        assert saved_alert.resolved_at is not None
        assert saved_alert.resolved_at.isoformat() == timestamp


def test_resolve_nonexistent_alert(app):
    client = app.test_client()

    response = client.patch(
        "/api/alerts/99999/resolve"
    )

    assert response.status_code == 404

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Alert not found."


def test_resolve_already_resolved_alert(app):
    with app.app_context():
        alert = create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="resolved",
        )
        alert_id = alert.id

    client = app.test_client()

    response = client.patch(
        f"/api/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 409

    data = response.get_json()

    assert data["success"] is False
    assert data["message"] == "Alert has already been resolved."


def test_get_alert_statistics_empty(app):
    client = app.test_client()

    response = client.get("/api/alerts/statistics")

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True

    statistics = data["statistics"]

    assert statistics["total_alerts"] == 0

    assert statistics["by_status"] == {
        "new": 0,
        "acknowledged": 0,
        "resolved": 0,
    }

    assert statistics["by_severity"] == {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }


def test_get_alert_statistics_by_status(app):
    with app.app_context():
        create_test_alert(
            "POSSIBLE_PORT_SCAN",
            "HIGH",
            status="new",
        )

        create_test_alert(
            "UNKNOWN_DEVICE",
            "MEDIUM",
            status="new",
        )

        create_test_alert(
            "DNS_QUERY_RATE",
            "LOW",
            status="acknowledged",
        )

        create_test_alert(
            "ARP_IP_MAC_CONFLICT",
            "CRITICAL",
            status="resolved",
        )

    client = app.test_client()

    response = client.get("/api/alerts/statistics")

    assert response.status_code == 200

    statistics = response.get_json()["statistics"]

    assert statistics["total_alerts"] == 4

    assert statistics["by_status"] == {
        "new": 2,
        "acknowledged": 1,
        "resolved": 1,
    }


def test_get_alert_statistics_by_severity(app):
    with app.app_context():
        create_test_alert("ALERT_LOW_1", "LOW")
        create_test_alert("ALERT_LOW_2", "LOW")
        create_test_alert("ALERT_MEDIUM", "MEDIUM")
        create_test_alert("ALERT_HIGH", "HIGH")
        create_test_alert("ALERT_CRITICAL", "CRITICAL")

    client = app.test_client()

    response = client.get("/api/alerts/statistics")

    assert response.status_code == 200

    statistics = response.get_json()["statistics"]

    assert statistics["by_severity"] == {
        "LOW": 2,
        "MEDIUM": 1,
        "HIGH": 1,
        "CRITICAL": 1,
    }


def test_get_alert_statistics_counts_are_consistent(app):
    with app.app_context():
        create_test_alert("ALERT_1", "LOW", status="new")
        create_test_alert("ALERT_2", "MEDIUM", status="new")
        create_test_alert(
            "ALERT_3",
            "HIGH",
            status="acknowledged",
        )
        create_test_alert(
            "ALERT_4",
            "CRITICAL",
            status="resolved",
        )

    client = app.test_client()

    response = client.get("/api/alerts/statistics")

    assert response.status_code == 200

    statistics = response.get_json()["statistics"]

    status_total = sum(
        statistics["by_status"].values()
    )

    severity_total = sum(
        statistics["by_severity"].values()
    )

    assert status_total == statistics["total_alerts"]
    assert severity_total == statistics["total_alerts"]
