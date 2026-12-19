"""Wake-on-LAN: wake a host with a magic packet.

The router sends it, with its adapter's ``wake`` (OpenWrt runs etherwake on the network the host is in).
When it cannot, and this server has an address in the host's subnet, this server broadcasts the packet
there instead. Every attempt is in the audit log. See docs/wake-on-lan.md.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Mapping

from . import audit
from . import validation as val
from .sync import AdapterError, Syncer

PORT = 9  # the discard port, the usual one: the network card only looks at the packet's content


class WakeError(Exception):
    pass


def magic_packet(mac: str) -> bytes:
    """Six 0xff bytes, then the MAC 16 times."""
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def local_address(ip: str) -> str:
    """The address this server would send from to reach ``ip``, or "" when it has no route. A UDP
    connect only picks the route; it sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, PORT))
            return s.getsockname()[0]
    except OSError:
        return ""


def send_local(mac: str, net: ipaddress.IPv4Network) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(magic_packet(mac), (str(net.broadcast_address), PORT))
    return f"Sent by this server to {net.broadcast_address}"


def wake(sy: Syncer, host: Mapping) -> str:
    """Wake ``host``. Returns how the packet went out; raises WakeError."""
    if not sy.settings.get("wol.enabled"):  # not an attempt, so not in the audit log
        raise WakeError("Wake-on-LAN is off. Turn it on in Settings.")
    name = host["hostname"]
    try:
        how = _send(sy, host)
    except WakeError as e:
        audit.record(sy.con, "host", "wake", name, f"Could not wake {name}: {e}")
        raise
    audit.record(sy.con, "host", "wake", name, f"Woke {name}: {how}", after={"mac": host["mac"]})
    return how


def _send(sy: Syncer, host: Mapping) -> str:
    if not host["mac"]:
        raise WakeError(f"{host['hostname']} has no MAC address to wake.")
    try:
        adapter = sy.adapter  # raises AdapterError when the router settings are incomplete
        if adapter is not None:
            return adapter.wake(host["mac"], host["ip"])
        failed = "No router is connected."
    except AdapterError as e:
        failed = f"The router did not send it: {str(e).rstrip('.')}."
    if not sy.settings.get("wol.local"):
        raise WakeError(f"{failed} Sending it from this server is off.")
    subnet = val.link(sy.inventory.subnet(host["subnet_id"]), sy.inventory.subnets())
    net = ipaddress.IPv4Network(subnet["cidr"])
    src = local_address(host["ip"])
    if not src or ipaddress.IPv4Address(src) not in net:
        raise WakeError(f"{failed} This server is not in {subnet['name']} ({net}), so it cannot send it either.")
    try:
        return f"{send_local(host['mac'], net)}. {failed}"  # why the router did not, so it gets fixed
    except OSError as e:
        raise WakeError(f"{failed} Sending it from this server failed too: {e}") from e
