import subprocess

from flask import Blueprint, current_app, jsonify, request

from app.services import nmap_runner

discovery_bp = Blueprint("discovery", __name__)
@discovery_bp.route("/discovery/interfaces", methods=["GET"])
def get_discovery_interfaces():
    try:
        interfaces = nmap_runner.get_available_interfaces()

        return jsonify({
            "success": True,
            "interfaces": interfaces,
        }), 200

    except RuntimeError:
        return jsonify({
            "success": False,
            "message": "Unable to retrieve network interfaces.",
        }), 503

@discovery_bp.route("/discovery/start", methods=["POST"])
def start_discovery():
    payload = request.get_json(silent=True) or {}

    if "interface" in payload:
        interface = payload["interface"]

        if (
            not isinstance(interface, str)
            or not interface.strip()
            or interface != interface.strip()
        ):
            return jsonify({
                "success": False,
                "message": "Invalid network interface.",
            }), 400
    else:
        interface = current_app.config.get("NETWATCH_INTERFACE")

    if not interface:
        return jsonify({
            "success": False,
            "message": "Network interface is not configured.",
        }), 500

    try:
        result = nmap_runner.run_network_discovery(interface)
        current_app.config["NETWATCH_INTERFACE"] = interface
        current_app.config["NETWATCH_CAPTURE_INTERFACE"] = interface

        return jsonify({
            "success": True,
            "message": "Network discovery completed.",
            "result": result,
        }), 200
    except ValueError:
        return jsonify({
            "success": False,
            "message": "Invalid network interface or network configuration.",
        }), 400

    except subprocess.TimeoutExpired:
        return jsonify({
            "success": False,
            "message": "Network discovery timed out.",
        }), 504
    except nmap_runner.NmapDiscoveryTimeout:
        return jsonify({
            "success": False,
            "message": "Network discovery timed out. Please try again.",
        }), 504
    except RuntimeError:
        return jsonify({
            "success": False,
            "message": "Network discovery could not be completed.",
        }), 503
