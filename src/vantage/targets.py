"""Target and port parsing, plus network classification for guardrails.

This module deals only with *addresses and ports as data* — the one function
that touches the network is :func:`resolve_host`, which is isolated so tests
and guardrail logic can stub it. Classification uses an explicit allow-list of
networks (loopback + RFC1918) rather than :pyattr:`ipaddress.IPv4Address.is_private`,
because ``is_private`` also covers ranges (link-local, CGNAT, etc.) that the
Vantage safety policy intentionally does *not* treat as auto-authorized.
"""

from __future__ import annotations

import ipaddress
import socket
from ipaddress import IPv4Network, IPv6Network

# Networks that may be scanned without the --authorized flag.
ALLOWED_NETWORKS: tuple[IPv4Network | IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),      # IPv4 loopback
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("10.0.0.0/8"),       # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),    # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC1918
)

# Guard against accidentally expanding an enormous CIDR into millions of hosts.
MAX_EXPANDED_HOSTS = 65_536


class TargetError(ValueError):
    """Raised when a target or port specification is invalid."""


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like ``"22,80,443,8000-8100"`` into sorted unique ints.

    Accepts comma-separated single ports and inclusive ``start-end`` ranges.
    Raises :class:`TargetError` on anything out of the 1-65535 range or malformed.
    """
    if not spec or not spec.strip():
        raise TargetError("empty port specification")

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError as exc:
                raise TargetError(f"invalid port range: {chunk!r}") from exc
            if lo > hi:
                raise TargetError(f"range start > end: {chunk!r}")
            for port in range(lo, hi + 1):
                _validate_port(port)
                ports.add(port)
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise TargetError(f"invalid port: {chunk!r}") from exc
            _validate_port(port)
            ports.add(port)

    if not ports:
        raise TargetError("no ports parsed from specification")
    return sorted(ports)


def _validate_port(port: int) -> None:
    if not (1 <= port <= 65535):
        raise TargetError(f"port out of range (1-65535): {port}")


def expand_targets(target: str) -> list[str]:
    """Expand a target into a list of host strings.

    Handles a single IP, a hostname, or a CIDR range. Hostnames are returned
    as-is (resolution/classification happens later); CIDRs are expanded into
    their host addresses (network/broadcast excluded for ranges wider than /31).
    """
    target = target.strip()
    if not target:
        raise TargetError("empty target")

    # CIDR notation -> expand to host addresses.
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise TargetError(f"invalid CIDR: {target!r}") from exc
        if net.num_addresses > MAX_EXPANDED_HOSTS:
            raise TargetError(
                f"CIDR {target} expands to {net.num_addresses} addresses "
                f"(max {MAX_EXPANDED_HOSTS}); narrow the range"
            )
        hosts = net.hosts() if net.num_addresses > 2 else net
        return [str(ip) for ip in hosts]

    # Single IP or hostname — returned verbatim.
    return [target]


def resolve_host(host: str) -> str:
    """Resolve a hostname to an IPv4/IPv6 address string.

    The only network-touching call in this module. If ``host`` already parses
    as an IP address it is returned unchanged (no DNS lookup).
    """
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    # getaddrinfo raises socket.gaierror on failure; let it propagate.
    info = socket.getaddrinfo(host, None)
    return info[0][4][0]


def is_allowed(ip: str) -> bool:
    """Return True if ``ip`` falls inside an :data:`ALLOWED_NETWORKS` range."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in ALLOWED_NETWORKS)
