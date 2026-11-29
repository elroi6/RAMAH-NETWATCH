import ipaddress
import subprocess

from flask import Blueprint, current_app, jsonify

from app import db
from app.models import Device
from app.services.device_enumerator import enumerate_device
from app.services.nmap_runner import get_interface_network


device_bp = Blueprint("devices", __name__)


def get_current_network():
    interface = current_app.config.get("NETWATCH_INTERFACE")

    if not interface:
        return None

    try:
        network = get_interface_network(interface)
        return ipaddress.ip_network(network, strict=False)

    except (
        ValueError,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
    ):
        return None


def serialize_device(device, current_network):
    data = device.to_dict()

    if current_network is None:
        data["network_scope"] = "unknown"
        return data

    try:
        device_ip = ipaddress.ip_address(device.ip_address)

        data["network_scope"] = (
            "current"
            if device_ip in current_network
            else "historical"
        )

    except ValueError:
        data["network_scope"] = "unknown"

    return data


@device_bp.route("/devices", methods=["GET"])
def get_devices():
    devices = Device.query.order_by(
        Device.last_seen.desc()
    ).all()

    current_network = get_current_network()

    return jsonify({
        "success": True,
        "count": len(devices),
        "devices": [
            serialize_device(device, current_network)
            for device in devices
        ]
    }), 200


@device_bp.route("/devices/<int:device_id>", methods=["GET"])
def get_device(device_id):
    device = db.session.get(Device, device_id)

    if device is None:
        return jsonify({
            "success": False,
            "message": "Device not found"
        }), 404

    current_network = get_current_network()

    return jsonify({
        "success": True,
        "device": serialize_device(device, current_network)
    }), 200


@device_bp.route(
    "/devices/<int:device_id>/enumerate",
    methods=["POST"]
)
def enumerate_device_route(device_id):
    device = db.session.get(Device, device_id)

    if device is None:
        return jsonify({
            "success": False,
            "message": "Device not found."
        }), 404

    try:
        result = enumerate_device(device.ip_address)

        return jsonify({
            "success": True,
            "message": "Device enumeration completed.",
            "device": result
        }), 200

    except ValueError as exc:
        message = str(exc)

        if message == "Device not found in inventory.":
            return jsonify({
                "success": False,
                "message": message
            }), 404

        return jsonify({
            "success": False,
            "message": "Invalid enumeration target."
        }), 400

    except RuntimeError:
        return jsonify({
            "success": False,
            "message": "Device enumeration could not be completed."
        }), 503
