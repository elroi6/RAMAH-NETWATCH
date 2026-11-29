from flask import Blueprint, jsonify, send_file

from app.services.report_generator import generate_report_summary
from app.services.pdf_report_generator import build_pdf_report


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


@report_bp.route("/reports/export/pdf", methods=["GET"])
def export_report_pdf():
    try:
        pdf_buffer = build_pdf_report()

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name="RAMAH-NETWATCH-Security-Report.pdf",
        )

    except Exception:
        return jsonify({
            "success": False,
            "message": "Unable to generate PDF report.",
        }), 500
