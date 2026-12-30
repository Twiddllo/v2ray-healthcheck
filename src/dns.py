#!/usr/bin/env python3

import ipaddress
import queue
import socket
import threading
import time
from typing import Any, List, Optional, Tuple, Union

_DNS_SLOTS = threading.BoundedSemaphore(64)
AddressInfo = Tuple[int, int, int, str, tuple]

# Documentation ranges are not routable, but they are harmless as synthetic
# targets in tests and do not expose internal services to SSRF.
_DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def is_blocked_address(address: str) -> bool:
    """Return True for loopback/private/link-local/reserved IP literals.

    Malformed strings return False so callers can report their own parse
    error. IPv4-mapped IPv6 addresses are inspected as IPv4.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except (ValueError, TypeError):
        return False

    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped

    if any(
        parsed.version == network.version and parsed in network
        for network in _DOCUMENTATION_NETWORKS
    ):
        return False

    if any(
        parsed.version == network.version and parsed in network
        for network in _EXTRA_BLOCKED_NETWORKS
    ):
        return True

    return bool(
        parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_unspecified
        or parsed.is_reserved
    )


def getaddrinfo_with_timeout(
    host: str,
    port: Optional[Union[int, str]],
    timeout: float,
    socket_type: int = socket.SOCK_STREAM,
) -> List[AddressInfo]:
    deadline = time.monotonic() + timeout
    if timeout <= 0 or not _DNS_SLOTS.acquire(timeout=timeout):
        return []

    result_queue: queue.Queue[List[Any]] = queue.Queue(maxsize=1)

    def lookup() -> None:
        try:
            result_queue.put(
                socket.getaddrinfo(host, port, type=socket_type)
            )
        except (OSError, TypeError, UnicodeError):
            result_queue.put([])
        finally:
            _DNS_SLOTS.release()

    thread = threading.Thread(target=lookup, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        _DNS_SLOTS.release()
        return []

    try:
        return result_queue.get(timeout=max(0, deadline - time.monotonic()))
    except queue.Empty:
        return []
