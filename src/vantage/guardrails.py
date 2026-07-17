"""Safety guardrails: authorization policy and rate-limit defaults.

Vantage refuses to scan anything outside loopback + RFC1918 unless the operator
passes ``--authorized`` and thereby asserts they own or have permission to test
the target. This module makes that decision (:func:`authorize`) as pure logic
over an injectable resolver, so it is fully testable without DNS or sockets. The
CLI turns a blocked decision into a non-zero exit and a warning into a printed
banner.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from vantage.targets import is_allowed, resolve_host

# Conservative rate-limit defaults so Vantage is not, out of the box, an
# aggressive scanner. All are overridable on the CLI.
DEFAULT_CONCURRENCY = 100
DEFAULT_TIMEOUT = 3.0
DEFAULT_MIN_DELAY = 0.0
MAX_CONCURRENCY = 500

WARNING_TEXT = (
    "You are scanning targets outside private/loopback ranges under --authorized. "
    "Only scan systems you own or have explicit written permission to test. "
    "Unauthorized scanning may be illegal."
)


def clamp_concurrency(value: int) -> int:
    """Keep concurrency within a sane 1..MAX_CONCURRENCY band."""
    return max(1, min(value, MAX_CONCURRENCY))


@dataclass(frozen=True)
class HostAuth:
    """Authorization outcome for a single host."""

    host: str
    ip: str | None
    is_private: bool
    permitted: bool
    note: str


@dataclass(frozen=True)
class AuthDecision:
    """Aggregate authorization decision for a scan's hosts."""

    authorized: bool
    hosts: tuple[HostAuth, ...]

    @property
    def blocked(self) -> list[HostAuth]:
        return [h for h in self.hosts if not h.permitted]

    @property
    def permitted_hosts(self) -> list[HostAuth]:
        return [h for h in self.hosts if h.permitted]

    @property
    def is_blocked(self) -> bool:
        return bool(self.blocked)

    @property
    def needs_warning(self) -> bool:
        """True when we're permitting a public target because of --authorized."""
        return self.authorized and any(
            h.permitted and not h.is_private for h in self.hosts
        )


def authorize(
    hosts: list[str],
    authorized: bool,
    resolver: Callable[[str], str] = resolve_host,
) -> AuthDecision:
    """Decide, per host, whether scanning is permitted.

    A host is permitted if it resolves into an allowed private/loopback range,
    OR the ``authorized`` flag is set. Hosts that fail to resolve are treated as
    non-private (blocked unless authorized), since we cannot confirm they are safe.
    """
    outcomes: list[HostAuth] = []
    for host in hosts:
        try:
            ip: str | None = resolver(host)
        except OSError:
            ip = None

        is_private = ip is not None and is_allowed(ip)
        permitted = is_private or authorized

        if ip is None:
            note = "unresolved — cannot confirm as private"
        elif is_private:
            note = "private/loopback range"
        elif authorized:
            note = "public — permitted by --authorized"
        else:
            note = "public — blocked without --authorized"

        outcomes.append(HostAuth(host, ip, is_private, permitted, note))

    return AuthDecision(authorized=authorized, hosts=tuple(outcomes))


def block_message(decision: AuthDecision) -> str:
    """Human-readable explanation for a blocked scan."""
    lines = ["Refusing to scan the following target(s) without --authorized:"]
    for h in decision.blocked:
        shown = h.host if h.ip in (None, h.host) else f"{h.host} ({h.ip})"
        lines.append(f"  - {shown}: {h.note}")
    lines.append("")
    lines.append(
        "By default Vantage only scans localhost, loopback, and RFC1918 private "
        "ranges. Re-run with --authorized ONLY for systems you own or are "
        "explicitly permitted to test."
    )
    return "\n".join(lines)
