import json
import subprocess
from types import SimpleNamespace

import pytest

from app.services import nmap_runner


def test_get_interface_network_returns_private_subnet(monkeypatch):
    interface_data = [{
        "addr_info": [{
            "family": "inet",
            "scope": "global",
            "local": "172.20.14.107",
            "prefixlen": 24,
        }]
    }]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/sbin/ip",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(interface_data),
            stderr="",
        ),
    )

    network = nmap_runner.get_interface_network("wlan0")

    assert network == "172.20.14.0/24"


def test_get_interface_network_rejects_loopback():
    with pytest.raises(ValueError):
        nmap_runner.get_interface_network("lo")


def test_get_interface_network_rejects_oversized_network(
    monkeypatch,
):
    interface_data = [{
        "addr_info": [{
            "family": "inet",
            "scope": "global",
            "local": "10.0.0.1",
            "prefixlen": 8,
        }]
    }]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/sbin/ip",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(interface_data),
            stderr="",
        ),
    )

    with pytest.raises(ValueError, match="too large"):
        nmap_runner.get_interface_network("wlan0")


def test_get_interface_network_handles_missing_interface(
    monkeypatch,
):
    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/sbin/ip",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Interface not found",
        ),
    )

    with pytest.raises(RuntimeError, match="Unable to inspect"):
        nmap_runner.get_interface_network("wlan0")


def test_run_network_discovery_executes_and_syncs_devices(
    monkeypatch,
):
    interface_data = [{
        "addr_info": [{
            "family": "inet",
            "scope": "global",
            "local": "172.20.14.107",
            "prefixlen": 24,
        }]
    }]

    discovery_xml = """<?xml version="1.0"?>
    <nmaprun>
        <host>
            <status state="up"/>
            <address addr="172.20.14.46" addrtype="ipv4"/>
            <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
        </host>
    </nmaprun>
    """

    identification_xml = """<?xml version="1.0"?>
    <nmaprun>
        <host>
            <status state="up"/>
            <address addr="172.20.14.46" addrtype="ipv4"/>
            <os>
                <osmatch name="Linux 5.X" accuracy="95"/>
            </os>
            <ports>
                <port protocol="tcp" portid="22">
                    <state state="open"/>
                    <service name="ssh" product="OpenSSH" version="9.2"/>
                </port>
            </ports>
        </host>
    </nmaprun>
    """

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: (
            "/usr/sbin/ip" if command == "ip"
            else "/usr/bin/nmap"
        ),
    )
    monkeypatch.setattr(
        nmap_runner,
        "resolve_mdns_hostnames",
        lambda devices: devices,
    )
    monkeypatch.setattr(
        nmap_runner,
        "resolve_netbios_hostnames",
        lambda devices: devices,
    )

    executed_commands = []

    def fake_run(command, **kwargs):
        executed_commands.append(command)

        if command[0] == "/usr/sbin/ip":
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(interface_data),
                stderr="",
            )

        xml_path = command[command.index("-oX") + 1]

        with open(xml_path, "w", encoding="utf-8") as file:
            if "-sn" in command:
                file.write(discovery_xml)
            else:
                file.write(identification_xml)

        return SimpleNamespace(
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    synchronized_devices = []

    def fake_sync(devices):
        synchronized_devices.extend(devices)

        return {
            "created": 1,
            "updated": 0,
            "total": 1,
        }

    monkeypatch.setattr(
        nmap_runner,
        "sync_discovered_devices",
        fake_sync,
    )

    result = nmap_runner.run_network_discovery("wlan0")

    assert result["interface"] == "wlan0"
    assert result["network"] == "172.20.14.0/24"
    assert result["discovered"] == 1
    assert result["created"] == 1
    assert result["updated"] == 0

    assert len(executed_commands) == 3

    discovery_command = executed_commands[1]
    identification_command = executed_commands[2]

    assert "-sn" in discovery_command
    assert "172.20.14.0/24" in discovery_command

    assert "-sV" in identification_command
    assert "-O" in identification_command
    assert "--top-ports" in identification_command
    assert "172.20.14.46" in identification_command

    assert len(synchronized_devices) == 1

    device = synchronized_devices[0]

    assert device["ip_address"] == "172.20.14.46"
    assert device["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert device["operating_system"] == "Linux 5.X"
    assert len(device["open_ports"]) == 1
    assert device["open_ports"][0]["port"] == 22
    assert device["open_ports"][0]["service"] == "ssh"


def test_resolve_mdns_hostnames_updates_device_hostnames(monkeypatch):
    devices = [
        {"ip_address": "10.161.141.150", "hostname": None},
        {"ip_address": "10.161.141.178", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/avahi-resolve",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                "10.161.141.150 wapfe0bcc.local\n"
                "10.161.141.178 DESKTOP-BOMK24S.local\n"
            ),
        ),
    )

    result = nmap_runner.resolve_mdns_hostnames(devices)

    assert result[0]["hostname"] == "wapfe0bcc.local"
    assert result[1]["hostname"] == "DESKTOP-BOMK24S.local"


def test_resolve_mdns_hostnames_handles_missing_avahi(monkeypatch):
    devices = [
        {"ip_address": "10.161.141.150", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: None,
    )

    result = nmap_runner.resolve_mdns_hostnames(devices)

    assert result == devices
    assert result[0]["hostname"] is None


def test_resolve_mdns_hostnames_handles_timeout(monkeypatch):
    devices = [
        {"ip_address": "10.161.141.150", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/avahi-resolve",
    )

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=args[0],
            timeout=15,
        )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    result = nmap_runner.resolve_mdns_hostnames(devices)

    assert result == devices
    assert result[0]["hostname"] is None


def test_resolve_mdns_hostnames_preserves_existing_hostname(
    monkeypatch,
):
    devices = [
        {
            "ip_address": "10.161.141.150",
            "hostname": "existing-host",
        },
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/avahi-resolve",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="10.161.141.150 discovered-host.local\n",
        ),
    )

    result = nmap_runner.resolve_mdns_hostnames(devices)

    assert result[0]["hostname"] == "existing-host"


def test_resolve_mdns_hostnames_handles_unresolved_devices(
    monkeypatch,
):
    devices = [
        {"ip_address": "10.161.141.150", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/avahi-resolve",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="",
        ),
    )

    result = nmap_runner.resolve_mdns_hostnames(devices)

    assert result == devices
    assert result[0]["hostname"] is None


def test_resolve_netbios_hostnames_updates_missing_hostname(
    monkeypatch,
):
    devices = [
        {"ip_address": "10.161.141.178", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmblookup",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                "DESKTOP-BOMK24S <00> - B <ACTIVE>\n"
                "WORKGROUP <00> - <GROUP> B <ACTIVE>\n"
                "DESKTOP-BOMK24S <20> - B <ACTIVE>\n"
            ),
        ),
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert result[0]["hostname"] == "DESKTOP-BOMK24S"


def test_resolve_netbios_hostnames_preserves_existing_hostname(
    monkeypatch,
):
    devices = [
        {
            "ip_address": "10.161.141.178",
            "hostname": "existing.local",
        },
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmblookup",
    )

    def unexpected_run(*args, **kwargs):
        raise AssertionError("NetBIOS should not run for named devices")

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        unexpected_run,
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert result[0]["hostname"] == "existing.local"


def test_resolve_netbios_hostnames_handles_missing_utility(
    monkeypatch,
):
    devices = [
        {"ip_address": "10.161.141.178", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: None,
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert result == devices


def test_resolve_netbios_hostnames_handles_timeout(monkeypatch):
    devices = [
        {"ip_address": "10.161.141.178", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmblookup",
    )

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=args[0],
            timeout=3,
        )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert result == devices


def test_resolve_netbios_hostnames_ignores_workgroup(
    monkeypatch,
):
    devices = [
        {"ip_address": "10.161.141.178", "hostname": None},
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmblookup",
    )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                "WORKGROUP <00> - <GROUP> B <ACTIVE>\n"
            ),
        ),
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert result[0]["hostname"] is None


def test_resolve_netbios_hostnames_uses_concurrent_workers(
    monkeypatch,
):
    devices = [
        {
            "ip_address": f"10.0.0.{index}",
            "hostname": None,
        }
        for index in range(1, 9)
    ]

    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmblookup",
    )

    submitted = []

    class FakeFuture:
        def __init__(self, ip_address):
            self.ip_address = ip_address

        def result(self):
            return f"HOST-{self.ip_address.split('.')[-1]}"

    class FakeExecutor:
        def __init__(self, max_workers):
            assert max_workers == 8

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def submit(self, function, binary, ip_address):
            submitted.append(ip_address)
            return FakeFuture(ip_address)

    monkeypatch.setattr(
        nmap_runner,
        "ThreadPoolExecutor",
        FakeExecutor,
    )

    result = nmap_runner.resolve_netbios_hostnames(devices)

    assert len(submitted) == 8
    assert result is devices

    for index, device in enumerate(result, start=1):
        assert device["hostname"] == f"HOST-{index}"


def test_run_network_discovery_handles_timeout(monkeypatch):
    monkeypatch.setattr(
        nmap_runner,
        "get_interface_network",
        lambda interface: "192.168.1.0/24",
    )
    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmap",
    )

    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=command,
            timeout=kwargs["timeout"],
        )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    with pytest.raises(
        RuntimeError,
        match="Nmap discovery timed out",
    ):
        nmap_runner.run_network_discovery("wlan0")


def test_run_network_discovery_handles_execution_error(monkeypatch):
    monkeypatch.setattr(
        nmap_runner,
        "get_interface_network",
        lambda interface: "192.168.1.0/24",
    )
    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmap",
    )

    def fake_run(command, **kwargs):
        raise OSError("Permission denied")

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    with pytest.raises(
        RuntimeError,
        match="Unable to execute Nmap: Permission denied",
    ):
        nmap_runner.run_network_discovery("wlan0")


def test_run_network_discovery_handles_nonzero_exit_code(monkeypatch):
    monkeypatch.setattr(
        nmap_runner,
        "get_interface_network",
        lambda interface: "192.168.1.0/24",
    )
    monkeypatch.setattr(
        nmap_runner.shutil,
        "which",
        lambda command: "/usr/bin/nmap",
    )

    def fake_run(command, **kwargs):
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Nmap permission denied",
        )

    monkeypatch.setattr(
        nmap_runner.subprocess,
        "run",
        fake_run,
    )

    with pytest.raises(
        RuntimeError,
        match="Nmap discovery failed: Nmap permission denied",
    ):
        nmap_runner.run_network_discovery("wlan0")
