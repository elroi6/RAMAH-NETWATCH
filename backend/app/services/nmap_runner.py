from concurrent.futures import ThreadPoolExecutor

import ipaddress
import json
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from pathlib import Path

from app.services.device_inventory import sync_discovered_devices
from app.services.nmap_discovery import parse_nmap_xml


MAX_NETWORK_ADDRESSES = 256
SCAN_TIMEOUT = 120
IDENTIFICATION_TIMEOUT = 180
NETBIOS_TIMEOUT = 3
NETBIOS_MAX_WORKERS = 8

class NmapDiscoveryTimeout(RuntimeError):
    """Raised when the main Nmap discovery scan times out."""

def get_available_interfaces():
    ip_binary = shutil.which("ip")

    if not ip_binary:
        raise RuntimeError("The ip command is not installed.")

    result = subprocess.run(
        [ip_binary, "-j", "-4", "addr", "show"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError("Unable to inspect network interfaces.")

    try:
        interfaces = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Invalid interface information.") from exc

    available = []

    for item in interfaces:
        name = item.get("ifname")

        if not name or name == "lo":
            continue

        for address in item.get("addr_info", []):
            if address.get("family") != "inet":
                continue

            if address.get("scope") != "global":
                continue

            try:
                network_interface = ipaddress.ip_interface(
                    f'{address["local"]}/{address["prefixlen"]}'
                )
                network = network_interface.network
            except (KeyError, ValueError):
                continue

            if not network.is_private:
                continue

            if network.num_addresses > MAX_NETWORK_ADDRESSES:
                continue

            available.append({
                "name": name,
                "address": str(network_interface),
                "network": str(network),
                "status": item.get("operstate", "UNKNOWN"),
            })

            break

    return available
def get_interface_network(interface):
    if not interface or interface == "lo":
        raise ValueError("Invalid network interface.")

    ip_binary = shutil.which("ip")

    if not ip_binary:
        raise RuntimeError("The ip command is not installed.")

    result = subprocess.run(
        [ip_binary, "-j", "-4", "addr", "show", "dev", interface],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError("Unable to inspect network interface.")

    try:
        interfaces = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Invalid interface information.") from exc

    for item in interfaces:
        for address in item.get("addr_info", []):
            if address.get("family") != "inet":
                continue

            if address.get("scope") != "global":
                continue

            network_interface = ipaddress.ip_interface(
                f'{address["local"]}/{address["prefixlen"]}'
            )

            network = network_interface.network

            if not network.is_private:
                raise ValueError("Only private IPv4 networks are supported.")

            if network.num_addresses > MAX_NETWORK_ADDRESSES:
                raise ValueError("Network is too large to scan.")

            return str(network)

    raise ValueError("No suitable IPv4 network found on this interface.")


def resolve_mdns_hostnames(devices):
    if not devices:
        return devices

    avahi_binary = shutil.which("avahi-resolve")

    if not avahi_binary:
        return devices

    targets = sorted({
        device["ip_address"]
        for device in devices
        if device.get("ip_address")
    })

    if not targets:
        return devices

    try:
        result = subprocess.run(
            [avahi_binary, "-a", "-4", *targets],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return devices

    if result.returncode != 0:
        return devices

    resolved_hostnames = {}

    for line in result.stdout.splitlines():
        parts = line.split()

        if len(parts) < 2:
            continue

        ip_address, hostname = parts[0], parts[1]

        if hostname and hostname.endswith(".local"):
            resolved_hostnames[ip_address] = hostname

    for device in devices:
        hostname = resolved_hostnames.get(device["ip_address"])

        if hostname and not device.get("hostname"):
            device["hostname"] = hostname

    return devices

def identify_discovered_devices(nmap_binary, devices, temporary_directory):
    if not devices:
        return devices

    xml_path = Path(temporary_directory) / "identification.xml"

    targets = sorted({
        device["ip_address"]
        for device in devices
    })

    command = [
        nmap_binary,
        "-sT",
        "-sV",
        "--version-light",
        "--top-ports",
        "100",
        "-n",
        "-oX",
        str(xml_path),
        *targets,
    ]

    command[1:1] = ["-O", "--osscan-limit"]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=IDENTIFICATION_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Nmap identification timed out after {IDENTIFICATION_TIMEOUT} seconds."
        ) from exc

    if result.returncode != 0:
        raise RuntimeError(
            f"Nmap identification failed: {result.stderr[:500]}"
        )

    try:
        tree = ET.parse(xml_path)
    except (ET.ParseError, OSError) as exc:
        raise RuntimeError(
            "Invalid Nmap identification output."
        ) from exc

    root = tree.getroot()

    identified_devices = {}

    for host in root.findall("host"):
        address_element = host.find("./address[@addrtype='ipv4']")

        if address_element is None:
            continue

        ip_address = address_element.get("addr")

        operating_system = None
        os_matches = host.findall("./os/osmatch")

        if os_matches:
            operating_system = os_matches[0].get("name")

        open_ports = []

        for port in host.findall("./ports/port"):
            state_element = port.find("state")

            if state_element is None:
                continue

            if state_element.get("state") != "open":
                continue

            service_element = port.find("service")

            service = {
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": "open",
                "service": None,
                "product": None,
                "version": None,
            }

            if service_element is not None:
                service["service"] = service_element.get("name")
                service["product"] = service_element.get("product")
                service["version"] = service_element.get("version")

            open_ports.append(service)

        identified_devices[ip_address] = {
            "operating_system": operating_system,
            "open_ports": open_ports,
        }

    for device in devices:
        identification = identified_devices.get(
            device["ip_address"],
            {},
        )

        device["operating_system"] = identification.get(
            "operating_system"
        )

        device["open_ports"] = identification.get(
            "open_ports",
            [],
        )

    return devices


def run_network_discovery(interface):
    target_network = get_interface_network(interface)

    nmap_binary = shutil.which("nmap")

    if not nmap_binary:
        raise RuntimeError("Nmap is not installed.")

    with tempfile.TemporaryDirectory(
        prefix="ramah-netwatch-"
    ) as temporary_directory:

        xml_path = Path(temporary_directory) / "discovery.xml"

        try:
            result = subprocess.run(
                [
                    nmap_binary,
                    "-sn",
                    "-oX",
                    str(xml_path),
                    target_network,
                ],
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise NmapDiscoveryTimeout(
                f"Nmap discovery timed out after {SCAN_TIMEOUT} seconds."
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"Unable to execute Nmap: {exc}"
            ) from exc

        if result.returncode != 0:
            error_message = result.stderr.strip() or "Unknown Nmap error."

            raise RuntimeError(
                f"Nmap discovery failed: {error_message[:500]}"
            )

        discovered_devices = parse_nmap_xml(xml_path)

        discovered_devices = resolve_mdns_hostnames(
            discovered_devices
        )

        discovered_devices = resolve_netbios_hostnames(
            discovered_devices
        )

        discovered_devices = identify_discovered_devices(
            nmap_binary,
            discovered_devices,
            temporary_directory,
        )

        synchronization = sync_discovered_devices(
            discovered_devices
        )

    return {
        "interface": interface,
        "network": target_network,
        "discovered": len(discovered_devices),
        "created": synchronization["created"],
        "updated": synchronization["updated"],
        "total": synchronization["total"],
    }
def lookup_netbios_hostname(nmblookup_binary, ip_address):
    try:
        result = subprocess.run(
            [
                nmblookup_binary,
                "-A",
                ip_address,
            ],
            capture_output=True,
            text=True,
            timeout=NETBIOS_TIMEOUT,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None

    if result.returncode != 0:
        return None

    for line in result.stdout.splitlines():
        parts = line.split()

        if len(parts) < 2:
            continue

        if (
            parts[1] == "<00>"
            and "<GROUP>" not in parts
            and "<ACTIVE>" in parts
        ):
            return parts[0]

    return None


def resolve_netbios_hostnames(devices):
    if not devices:
        return devices

    nmblookup_binary = shutil.which("nmblookup")

    if not nmblookup_binary:
        return devices

    pending_devices = [
        device
        for device in devices
        if device.get("ip_address") and not device.get("hostname")
    ]

    if not pending_devices:
        return devices

    worker_count = min(
        NETBIOS_MAX_WORKERS,
        len(pending_devices),
    )

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(
                lookup_netbios_hostname,
                nmblookup_binary,
                device["ip_address"],
            )
            for device in pending_devices
        ]

        for device, future in zip(pending_devices, futures):
            hostname = future.result()

            if hostname and not device.get("hostname"):
                device["hostname"] = hostname

    return devices
