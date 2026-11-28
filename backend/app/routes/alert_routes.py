from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from app import db
from app.models import Alert


alert_bp = Blueprint("alerts", __name__)

VALID_SEVERITIES = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}

VALID_STATUSES = {
    "new",
    "acknowledged",
    "resolved",
}

DEFAULT_PAGE = 1
DEFAULT_PER_PAGE = 20
MAX_PER_PAGE = 100


def parse_positive_integer(value, default):
    if value is None:
        return default

    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError

    if number < 1:
        raise ValueError

    return number


@alert_bp.route("/alerts", methods=["GET"])
def get_alerts():
    severity = request.args.get("severity")
    status = request.args.get("status")
    search = request.args.get("search", "").strip()

    try:
        page = parse_positive_integer(
            request.args.get("page"),
            DEFAULT_PAGE,
        )

        per_page = parse_positive_integer(
            request.args.get("per_page"),
            DEFAULT_PER_PAGE,
        )

    except ValueError:
        return jsonify({
            "success": False,
            "message": "Page and per_page must be positive integers.",
        }), 400

    if per_page > MAX_PER_PAGE:
        return jsonify({
            "success": False,
            "message": f"per_page cannot exceed {MAX_PER_PAGE}.",
        }), 400

    if severity is not None:
        severity = severity.upper()

        if severity not in VALID_SEVERITIES:
            return jsonify({
                "success": False,
                "message": "Invalid severity filter.",
            }), 400

    if status is not None:
        status = status.lower()

        if status not in VALID_STATUSES:
            return jsonify({
                "success": False,
                "message": "Invalid status filter.",
            }), 400

    query = Alert.query

    # Search alert type, source IP, and destination IP.
    if search:
        search_term = f"%{search}%"

        query = query.filter(
            db.or_(
                Alert.alert_type.ilike(search_term),
                Alert.source_ip.ilike(search_term),
                Alert.destination_ip.ilike(search_term),
            )
        )

    # Apply severity filter.
    if severity is not None:
        query = query.filter(
            Alert.severity == severity
        )

    # Apply status filter.
    if status is not None:
        query = query.filter(
            Alert.status == status
        )

    total = query.count()

    alerts = (
        query
        .order_by(
            Alert.last_detected.desc(),
            Alert.id.desc(),
        )
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )

    pages = (total + per_page - 1) // per_page

    return jsonify({
        "success": True,
        "count": len(alerts),
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
        "alerts": [
            alert.to_dict()
            for alert in alerts
        ],
    }), 200


@alert_bp.route("/alerts/<int:alert_id>", methods=["GET"])
def get_alert(alert_id):
    alert = db.session.get(Alert, alert_id)

    if alert is None:
        return jsonify({
            "success": False,
            "message": "Alert not found.",
        }), 404

    return jsonify({
        "success": True,
        "alert": alert.to_dict(),
    }), 200


@alert_bp.route(
    "/alerts/<int:alert_id>/acknowledge",
    methods=["PATCH"],
)
def acknowledge_alert(alert_id):
    alert = db.session.get(Alert, alert_id)

    if alert is None:
        return jsonify({
            "success": False,
            "message": "Alert not found.",
        }), 404

    if alert.status == "acknowledged":
        return jsonify({
            "success": False,
            "message": "Alert has already been acknowledged.",
        }), 409

    if alert.status == "resolved":
        return jsonify({
            "success": False,
            "message": "Resolved alerts cannot be acknowledged.",
        }), 409

    if alert.status != "new":
        return jsonify({
            "success": False,
            "message": "Alert cannot be acknowledged from its current status.",
        }), 409

    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.now(timezone.utc)

    try:
        db.session.commit()

    except Exception:
        db.session.rollback()

        return jsonify({
            "success": False,
            "message": "Unable to acknowledge alert.",
        }), 500

    return jsonify({
        "success": True,
        "message": "Alert acknowledged successfully.",
        "alert": alert.to_dict(),
    }), 200


@alert_bp.route(
    "/alerts/<int:alert_id>/resolve",
    methods=["PATCH"],
)
def resolve_alert(alert_id):
    alert = db.session.get(Alert, alert_id)

    if alert is None:
        return jsonify({
            "success": False,
            "message": "Alert not found.",
        }), 404

    if alert.status == "resolved":
        return jsonify({
            "success": False,
            "message": "Alert has already been resolved.",
        }), 409

    if alert.status not in {"new", "acknowledged"}:
        return jsonify({
            "success": False,
            "message": "Alert cannot be resolved from its current status.",
        }), 409

    alert.status = "resolved"
    alert.resolved_at = datetime.now(timezone.utc)

    try:
        db.session.commit()

    except Exception:
        db.session.rollback()

        return jsonify({
            "success": False,
            "message": "Unable to resolve alert.",
        }), 500

    return jsonify({
        "success": True,
        "message": "Alert resolved successfully.",
        "alert": alert.to_dict(),
    }), 200


@alert_bp.route("/alerts/statistics", methods=["GET"])
def get_alert_statistics():
    total_alerts = Alert.query.count()

    status_counts = {
        status: Alert.query.filter_by(status=status).count()
        for status in VALID_STATUSES
    }

    severity_counts = {
        severity: Alert.query.filter_by(severity=severity).count()
        for severity in VALID_SEVERITIES
    }

    return jsonify({
        "success": True,
        "statistics": {
            "total_alerts": total_alerts,
            "by_status": {
                "new": status_counts["new"],
                "acknowledged": status_counts["acknowledged"],
                "resolved": status_counts["resolved"],
            },
            "by_severity": {
                "LOW": severity_counts["LOW"],
                "MEDIUM": severity_counts["MEDIUM"],
                "HIGH": severity_counts["HIGH"],
                "CRITICAL": severity_counts["CRITICAL"],
            },
        },
    }), 200
