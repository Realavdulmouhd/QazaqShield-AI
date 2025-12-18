"""Network egress policy for any component that dereferences user-supplied URLs.

Active URL analysis (following redirects, reading TLS certificates) is disabled in
the API process. When it is enabled it must run in a separate, isolated worker
with its own egress firewall. This module is the in-process half of that control:
it decides whether an address may be contacted at all, so that a fetcher cannot be
pointed at internal services (SSRF), cloud metadata endpoints, or loopback.

Callers must resolve the host once, check *every* resolved address with
``check_addresses``, and then connect to the checked address (not re-resolve the
name), otherwise DNS rebinding can swap in a private address between check and use.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass

# IPv4 ranges blocked on top of ``is_global``: cloud metadata, carrier-grade NAT,
# the deprecated 6to4 relay anycast range and the Azure host address.
BLOCKED_V4 = tuple(
    ipaddress.ip_network(n)
    for n in (
        "169.254.169.254/32",
        "100.64.0.0/10",
        "192.88.99.0/24",
        "168.63.129.16/32",
    )
)
# IPv6 is allow-listed: only global unicast (2000::/3) may be contacted, minus
# translation and tunnelling prefixes that can reach IPv4 space and the AWS
# metadata address. Everything else, including IPv4-mapped, IPv4-compatible,
# site-local and unique-local addresses, is refused.
GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")
BLOCKED_V6 = tuple(
    ipaddress.ip_network(n)
    for n in (
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
        "fd00:ec2::254/128",
    )
)
ALLOWED_PORTS = frozenset({80, 443})


class EgressDenied(Exception):  # noqa: N818 - "denied" reads better than "DeniedError"
    """Raised when policy forbids contacting an address."""


@dataclass(frozen=True, slots=True)
class Resolved:
    host: str
    port: int
    addresses: tuple[str, ...]


def is_public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip not in GLOBAL_UNICAST_V6 or any(ip in net for net in BLOCKED_V6):
            return False
        return ip.is_global
    if not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in net for net in BLOCKED_V4)


def check_addresses(addresses: Iterable[str]) -> None:
    addrs = list(addresses)
    if not addrs:
        raise EgressDenied("host did not resolve")
    bad = [a for a in addrs if not is_public(a)]
    if bad:
        raise EgressDenied(f"non-public address: {', '.join(bad)}")


def resolve_checked(host: str, port: int) -> Resolved:
    """Resolve and apply policy. Rejects the whole host if any address is non-public.

    This call does not bound resolution time. The fetcher worker must run it under
    its own deadline (a resolver with a timeout, or a thread it can abandon); a
    process-wide socket timeout would change every other socket and still not
    limit getaddrinfo.
    """
    if port not in ALLOWED_PORTS:
        raise EgressDenied(f"port {port} not allowed")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EgressDenied(f"resolution failed: {exc}") from exc
    addrs = tuple(dict.fromkeys(str(i[4][0]) for i in infos))
    check_addresses(addrs)
    return Resolved(host, port, addrs)
