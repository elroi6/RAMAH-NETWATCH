from datetime import datetime, timezone
import ipaddress
import math

from app import db
from app.models import Alert


VALID_SEVERITIES = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}


def convert_timestamp(value):
    if value is None:
        return datetime.now(timezone.utc)

    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):
        raise ValueError("Invalid alert timestamp.")

    try:
        return datetime.fromtimestamp(
            value,
            tz=timezone.utc,
        )
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("Invalid alert timestamp.") from exc


def validate_ip_address(value, field_name):
    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(f"Invalid alert {field_name}.")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"Invalid alert {field_name}.") from exc


def create_alert_record(alert_data):
    if not isinstance(alert_data, dict):
        raise ValueError("Alert must be a dictionary.")

    alert_type = alert_data.get("type")
    severity = alert_data.get("severity")

    if (
        not isinstance(alert_type, str)
        or not alert_type
        or len(alert_type) > 100
    ):
        raise ValueError("Invalid alert type.")

    if (
        not isinstance(severity, str)
        or severity not in VALID_SEVERITIES
    ):
        raise ValueError("Invalid alert severity.")

    source_ip = alert_data.get(
        "source_ip",
        alert_data.get("ip_address"),
    )

    destination_ip = alert_data.get("destination_ip")

    source_ip = validate_ip_address(
        source_ip,
        "source IP",
    )

    destination_ip = validate_ip_address(
        destination_ip,
        "destination IP",
    )

    first_detected = convert_timestamp(
        alert_data.get("first_seen")
    )

    last_detected = convert_timestamp(
        alert_data.get("last_seen")
    )

    details = {
        key: value
        for key, value in alert_data.items()
        if key not in {
            "type",
            "severity",
            "source_ip",
            "destination_ip",
            "ip_address",
            "first_seen",
            "last_seen",
        }
    }

    description = (
        alert_type.replace("_", " ").capitalize()
        + " detected."
    )

    return Alert(
        alert_type=alert_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        description=description,
        details=details,
        first_detected=first_detected,
        last_detected=last_detected,
    )


def store_alerts(alerts):
    if not isinstance(alerts, list):
        raise TypeError("Expected a list of alerts.")

    if not alerts:
        return []

    try:
        records = [
            create_alert_record(alert)
            for alert in alerts
        ]

        db.session.add_all(records)
        db.session.commit()

        return records

    except Exception:
        db.session.rollback()
        raise
