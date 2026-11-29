import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()

    devices = []

    for host in root.findall("host"):
        status_element = host.find("status")

        if status_element is None:
            continue

        if status_element.get("state") != "up":
            continue

        ip_address = None
        mac_address = None
        hostname = None
        operating_system = None

        for address in host.findall("address"):
            address_type = address.get("addrtype")

            if address_type == "ipv4":
                ip_address = address.get("addr")

            elif address_type == "mac":
                mac_address = address.get("addr")

        hostname_elements = host.findall("./hostnames/hostname")

        for hostname_element in hostname_elements:
            hostname = hostname_element.get("name")

            if hostname:
                break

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

        if not ip_address:
            continue

        devices.append({
            "ip_address": ip_address,
            "mac_address": mac_address,
            "hostname": hostname,
            "operating_system": operating_system,
            "status": "online",
            "open_ports": open_ports,
        })

    return devices
