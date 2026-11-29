from collections import Counter

from app.models import Alert, Device
from app.routes.device_routes import (
    get_current_network,
    serialize_device,
)


def generate_inventory_report():
    devices = Device.query.all()
    current_network = get_current_network()

    scope_counts = Counter()
    status_counts = Counter()

    for device in devices:
        serialized = serialize_device(device, current_network)

        scope_counts[serialized["network_scope"]] += 1
        status_counts[(device.status or "unknown").lower()] += 1

    return {
        "total_devices": len(devices),
        "by_network_scope": {
            "current": scope_counts["current"],
            "historical": scope_counts["historical"],
            "unknown": scope_counts["unknown"],
        },
        "by_status": {
            "online": status_counts["online"],
            "offline": status_counts["offline"],
            "unknown": status_counts["unknown"],
        },
    }


def generate_security_report():
    total_alerts = Alert.query.count()

    severity_counts = {
        severity: Alert.query.filter_by(
            severity=severity
        ).count()
        for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    }

    status_counts = {
        status: Alert.query.filter_by(
            status=status
        ).count()
        for status in ("new", "acknowledged", "resolved")
    }

    recent_alerts = (
        Alert.query
        .order_by(
            Alert.last_detected.desc(),
            Alert.id.desc(),
        )
        .limit(10)
        .all()
    )

    return {
        "total_alerts": total_alerts,
        "by_severity": severity_counts,
        "by_status": status_counts,
        "recent_alerts": [
            alert.to_dict()
            for alert in recent_alerts
        ],
    }


def generate_report_summary():
    return {
        "inventory": generate_inventory_report(),
        "security": generate_security_report(),
    }
