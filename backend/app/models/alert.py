
from datetime import datetime, timezone

from app import db


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(
        db.Integer,
        primary_key=True,
    )

    alert_type = db.Column(
        db.String(100),
        nullable=False,
        index=True,
    )

    severity = db.Column(
        db.String(20),
        nullable=False,
        index=True,
    )

    source_ip = db.Column(
        db.String(45),
        nullable=True,
        index=True,
    )

    destination_ip = db.Column(
        db.String(45),
        nullable=True,
        index=True,
    )

    description = db.Column(
        db.String(500),
        nullable=False,
    )

    details = db.Column(
        db.JSON,
        nullable=False,
        default=dict,
    )

    status = db.Column(
        db.String(20),
        nullable=False,
        default="new",
        index=True,
    )

    first_detected = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    last_detected = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    acknowledged_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    resolved_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
    )

    def to_dict(self):
        return {
            "id": self.id,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "description": self.description,
            "details": self.details,
            "status": self.status,
            "first_detected": self.first_detected.isoformat(),
            "last_detected": self.last_detected.isoformat(),
            "acknowledged_at": (
                self.acknowledged_at.isoformat()
                if self.acknowledged_at else None
            ),
            "resolved_at": (
                self.resolved_at.isoformat()
                if self.resolved_at else None
            ),
        }
