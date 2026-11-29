from flask import Blueprint, jsonify

from app.services.report_generator import generate_report_summary


report_bp = Blueprint("reports", __name__)


@report_bp.route("/reports/summary", methods=["GET"])
def get_report_summary():
    try:
        summary = generate_report_summary()

        return jsonify({
            "success": True,
            "report": summary,
        }), 200

    except Exception:
        return jsonify({
            "success": False,
            "message": "Unable to generate report summary.",
        }), 500
