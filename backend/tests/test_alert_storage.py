
import pytest

from app import db
from app.models import Alert
from app.services.alert_storage import (
    convert_timestamp,
    create_alert_record,
    store_alerts,
)


def test_store_port_scan_alert(app):
    with app.app_context():
        alerts = [{
            "type": "POSSIBLE_PORT_SCAN",
            "severity": "HIGH",
            "source_ip": "192.168.1.50",
            "destination_ip": "192.168.1.10",
            "unique_destination_ports": 15,
            "syn_packets": 20,
            "time_window_seconds": 10,
            "first_seen": 1000.0,
            "last_seen": 1010.0,
        }]

        saved = store_alerts(alerts)

        assert len(saved) == 1
        assert saved[0].alert_type == "POSSIBLE_PORT_SCAN"
        assert saved[0].source_ip == "192.168.1.50"
        assert saved[0].destination_ip == "192.168.1.10"
        assert saved[0].details["unique_destination_ports"] == 15
        assert saved[0].details["syn_packets"] == 20
        assert Alert.query.count() == 1


def test_store_arp_alert(app):
    with app.app_context():
        saved = store_alerts([{
            "type": "ARP_IP_MAC_CONFLICT",
            "severity": "HIGH",
            "ip_address": "192.168.1.25",
            "conflicting_macs": [
                "aa:bb:cc:dd:ee:01",
                "aa:bb:cc:dd:ee:02",
            ],
            "time_window_seconds": 30,
        }])

        assert saved[0].source_ip == "192.168.1.25"
        assert saved[0].details["conflicting_macs"] == [
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
        ]


@pytest.mark.parametrize(
    "alert_type,details",
    [
        (
            "DNS_QUERY_RATE",
            {"query_count": 120},
        ),
        (
            "DNS_UNIQUE_DOMAIN_SPIKE",
            {"unique_domain_count": 60},
        ),
        (
            "DNS_NXDOMAIN_SPIKE",
            {"nxdomain_count": 15},
        ),
        (
            "POSSIBLE_DNS_TUNNELING",
            {"suspicious_domains": ["example.test"]},
        ),
    ],
)
def test_store_dns_alerts(app, alert_type, details):
    with app.app_context():
        alert = {
            "type": alert_type,
            "severity": "MEDIUM",
            "source_ip": "192.168.1.50",
            **details,
        }

        saved = store_alerts([alert])

        assert saved[0].alert_type == alert_type

        for key, value in details.items():
            assert saved[0].details[key] == value


def test_store_unknown_device_alert(app):
    with app.app_context():
        saved = store_alerts([{
            "type": "UNKNOWN_DEVICE",
            "severity": "MEDIUM",
            "source_ip": "192.168.1.60",
            "source_mac": "aa:bb:cc:dd:ee:60",
        }])

        assert saved[0].source_ip == "192.168.1.60"
        assert saved[0].details["source_mac"] == "aa:bb:cc:dd:ee:60"


def test_store_changed_device_mac_alert(app):
    with app.app_context():
        saved = store_alerts([{
            "type": "DEVICE_MAC_CHANGED",
            "severity": "MEDIUM",
            "source_ip": "192.168.1.20",
            "source_mac": "aa:bb:cc:dd:ee:20",
        }])

        assert saved[0].alert_type == "DEVICE_MAC_CHANGED"


def test_store_empty_alert_list(app):
    with app.app_context():
        assert store_alerts([]) == []
        assert Alert.query.count() == 0


def test_reject_non_list_alerts(app):
    with app.app_context():
        with pytest.raises(TypeError):
            store_alerts({})


@pytest.mark.parametrize(
    "alert_data",
    [
        None,
        {},
        {"type": "", "severity": "HIGH"},
        {"type": "TEST", "severity": "INVALID"},
        {"type": "TEST", "severity": "HIGH", "source_ip": 123},
        {
            "type": "TEST",
            "severity": "HIGH",
            "destination_ip": 123,
        },
    ],
)
def test_reject_invalid_alert_data(app, alert_data):
    with app.app_context():
        with pytest.raises(ValueError):
            store_alerts([alert_data])

        assert Alert.query.count() == 0


@pytest.mark.parametrize(
    "timestamp",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        "invalid",
    ],
)
def test_reject_invalid_timestamps(app, timestamp):
    with app.app_context():
        with pytest.raises(ValueError):
            convert_timestamp(timestamp)


def test_convert_unix_timestamp(app):
    with app.app_context():
        result = convert_timestamp(1000.0)

        assert result.timestamp() == 1000.0
        assert result.tzinfo is not None


def test_create_alert_description(app):
    with app.app_context():
        alert = create_alert_record({
            "type": "POSSIBLE_PORT_SCAN",
            "severity": "HIGH",
        })

        assert alert.description == "Possible port scan detected."


def test_store_alerts_rolls_back_on_commit_failure(app, monkeypatch):
    with app.app_context():
        def fail_commit():
            raise RuntimeError("Database commit failed.")

        monkeypatch.setattr(db.session, "commit", fail_commit)

        with pytest.raises(RuntimeError):
            store_alerts([{
                "type": "UNKNOWN_DEVICE",
                "severity": "MEDIUM",
                "source_ip": "192.168.1.60",
            }])

        assert Alert.query.count() == 0


@pytest.mark.parametrize(
    "ip_address",
    [
        "192.168.1.50",
        "10.0.0.1",
        "2001:db8::1",
        "::1",
    ],
)
def test_accept_valid_alert_ip_addresses(app, ip_address):
    with app.app_context():
        saved = store_alerts([{
            "type": "UNKNOWN_DEVICE",
            "severity": "MEDIUM",
            "source_ip": ip_address,
        }])

        assert saved[0].source_ip == ip_address


@pytest.mark.parametrize(
    "ip_address",
    [
        "999.999.999.999",
        "192.168.1",
        "not-an-ip",
        "192.168.1.50; DROP TABLE alerts",
        "",
    ],
)
def test_reject_invalid_alert_ip_addresses(app, ip_address):
    with app.app_context():
        with pytest.raises(ValueError):
            store_alerts([{
                "type": "UNKNOWN_DEVICE",
                "severity": "MEDIUM",
                "source_ip": ip_address,
            }])

        assert Alert.query.count() == 0


def test_reject_invalid_destination_ip_address(app):
    with app.app_context():
        with pytest.raises(ValueError):
            store_alerts([{
                "type": "POSSIBLE_PORT_SCAN",
                "severity": "HIGH",
                "source_ip": "192.168.1.50",
                "destination_ip": "invalid-ip",
            }])

        assert Alert.query.count() == 0
