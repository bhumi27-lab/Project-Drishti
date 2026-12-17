"""The last check before any action: is this target allowed to be touched at all?

Protected whatever the configuration says: loopback and other non-host addresses, and
this machine itself. On top of that ``IP_ALLOWLIST`` and ``HOST_ALLOWLIST`` (put the
gateway there). It applies to automatic and to analyst-approved actions alike.
"""

import ipaddress
import socket
from functools import lru_cache

from app.core.config import Settings
from app.schemas.action import PlannedAction

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_ip(value: str | None) -> IpAddress | None:
    """The address, with an IPv4 address written as IPv6 (``::ffff:127.0.0.1``) turned back, so it cannot slip past."""
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def same_host(a: str, b: str) -> bool:
    """Case-insensitive; a short name matches the full one (``ws1`` and ``WS1.corp.local``)."""
    a, b = a.strip().rstrip(".").lower(), b.strip().rstrip(".").lower()
    return a == b or (("." not in a or "." not in b) and a.split(".")[0] == b.split(".")[0])


@lru_cache(maxsize=1)
def this_machine() -> tuple[str, frozenset[IpAddress]]:
    """Name and addresses of the machine Drishti runs on."""
    name = socket.gethostname()
    try:
        found = {parse_ip(str(info[4][0]).split("%")[0]) for info in socket.getaddrinfo(name, None)}
    except OSError:
        found = set()
    return name, frozenset(ip for ip in found if ip is not None)


def refusal(action: PlannedAction, settings: Settings) -> str | None:
    """Why this target must not be touched, or None if it may be."""
    own_name, own_ips = this_machine()
    if action.type == "block_ip":
        ip = parse_ip(action.ip)
        if ip is None:
            return f"{action.ip!r} is not an IP address"
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
            return f"{ip} is never blocked (loopback or not a single machine's address)"
        if ip in own_ips:
            return f"{ip} is the machine Drishti runs on"
        if any(ip in net for net in settings.IP_ALLOWLIST):  # an address of the other IP version is simply not in it
            return f"{ip} is on the IP allowlist"
        return None
    if not action.host:
        return f"{action.type} needs a host"
    if action.type == "kill_process" and not action.process_guid:
        return "kill_process needs a ProcessGuid"
    if same_host(action.host, own_name) or same_host(action.host, "localhost"):
        return f"{action.host} is the machine Drishti runs on"
    if any(same_host(action.host, allowed) for allowed in settings.HOST_ALLOWLIST):
        return f"{action.host} is on the host allowlist"
    return None
