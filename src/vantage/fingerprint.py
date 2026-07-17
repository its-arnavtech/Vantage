"""Banner grabbing and service/version fingerprinting.

The fingerprint registry is deliberately a plain module-level list of
:class:`Fingerprint` records, each pairing a compiled regex with a parser. New
signatures are added with :func:`register` (or by appending to
:data:`FINGERPRINTS`), so extending detection never requires touching the match
loop. :func:`fingerprint_banner` is pure string-in / ``ServiceInfo``-out, which
makes it trivial to unit-test against captured banner strings with no sockets.

``product`` values are canonical, lower-friendly keys (e.g. ``"OpenSSH"``,
``"nginx"``) so :mod:`vantage.cve` can match them case-insensitively against the
CVE dataset.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass

from vantage.models import ServiceInfo

# Ports where the server stays silent until it receives a request, so we send an
# HTTP probe immediately instead of waiting for a banner that never comes.
HTTP_PORTS: frozenset[int] = frozenset(
    {80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000}
)

_MAX_BANNER = 512


@dataclass(frozen=True)
class Fingerprint:
    """One entry in the fingerprint registry."""

    name: str
    pattern: re.Pattern[str]
    parse: Callable[[re.Match[str], str], ServiceInfo]


FINGERPRINTS: list[Fingerprint] = []


def register(
    name: str,
    pattern: str,
    product: str,
    protocol: str | None = None,
    *,
    flags: int = re.IGNORECASE,
    parser: Callable[[re.Match[str], str], ServiceInfo] | None = None,
) -> None:
    """Add a fingerprint to the registry.

    By default the version is pulled from a named ``version`` group when the
    pattern defines one; pass ``parser`` for anything more bespoke.
    """
    compiled = re.compile(pattern, flags)

    def default_parser(match: re.Match[str], banner: str) -> ServiceInfo:
        version = None
        if "version" in match.groupdict():
            version = match.group("version")
        return ServiceInfo(
            product=product,
            version=version,
            protocol=protocol,
            raw_banner=banner[:_MAX_BANNER],
        )

    FINGERPRINTS.append(Fingerprint(name, compiled, parser or default_parser))


def _generic_http_parser(match: re.Match[str], banner: str) -> ServiceInfo:
    return ServiceInfo(
        product=match.group("product"),
        version=match.groupdict().get("version"),
        protocol="http",
        raw_banner=banner[:_MAX_BANNER],
    )


def fingerprint_banner(banner: str | None) -> ServiceInfo | None:
    """Return the first matching :class:`ServiceInfo`, or ``None``.

    Registry order is significant — more specific signatures are registered
    first so, e.g., MariaDB wins over the generic MySQL handshake pattern.
    """
    if not banner:
        return None
    for fp in FINGERPRINTS:
        match = fp.pattern.search(banner)
        if match:
            return fp.parse(match, banner)
    return None


# --------------------------------------------------------------------------- #
# Registry — order matters (first match wins). Specific before generic.
# --------------------------------------------------------------------------- #

# SSH
register("openssh", r"OpenSSH[_/](?P<version>\d+\.\d+(?:p\d+)?)", "OpenSSH", "ssh")
register("dropbear", r"dropbear[_ ](?P<version>\d{4}\.\d+)", "Dropbear", "ssh")

# HTTP servers
register("nginx", r"nginx/(?P<version>\d+\.\d+\.\d+)", "nginx", "http")
register("apache", r"Apache/(?P<version>\d+\.\d+\.\d+)", "Apache", "http")
register("lighttpd", r"lighttpd/(?P<version>\d+\.\d+\.\d+)", "lighttpd", "http")
register("iis", r"Microsoft-IIS/(?P<version>\d+\.\d+)", "Microsoft-IIS", "http")

# FTP
register("vsftpd", r"vsFTPd\s+(?P<version>\d+\.\d+\.\d+)", "vsftpd", "ftp")
register("proftpd", r"ProFTPD\s+(?P<version>\d+\.\d+\.\d+)", "ProFTPD", "ftp")
register("pureftpd", r"Pure-FTPd", "Pure-FTPd", "ftp")

# SMTP
register("exim", r"Exim\s+(?P<version>\d+\.\d+(?:\.\d+)?)", "Exim", "smtp")
register("sendmail", r"Sendmail\s+(?P<version>\d+\.\d+\.\d+)", "Sendmail", "smtp")
register("postfix", r"ESMTP\s+Postfix", "Postfix", "smtp")

# IMAP/POP
register("dovecot", r"Dovecot", "Dovecot", "imap")

# Databases / caches
register("mariadb", r"(?P<version>\d+\.\d+\.\d+)-MariaDB", "MariaDB", "mysql")
register(
    "mysql",
    r"(?P<version>\d+\.\d+\.\d+)[^\d].{0,300}?mysql_native_password",
    "MySQL",
    "mysql",
    flags=re.IGNORECASE | re.DOTALL,
)
register("redis", r"redis_version:(?P<version>\d+\.\d+\.\d+)", "Redis", "redis")

# Generic HTTP Server header (last-resort, informational only)
register(
    "http-server",
    r"Server:\s*(?P<product>[\w.\-]+)(?:/(?P<version>[\w.]+))?",
    "",  # product supplied by custom parser
    "http",
    parser=_generic_http_parser,
)


# --------------------------------------------------------------------------- #
# Banner grabbing (the only network-touching part of this module).
# --------------------------------------------------------------------------- #


async def _read_some(reader: asyncio.StreamReader, timeout: float, n: int) -> bytes:
    """Read up to ``n`` bytes, returning ``b""`` on timeout rather than raising."""
    try:
        return await asyncio.wait_for(reader.read(n), timeout=timeout)
    except (asyncio.TimeoutError, TimeoutError):
        return b""


def _http_probe(host: str) -> bytes:
    return f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode()


async def grab_banner(host: str, port: int, timeout: float, read_bytes: int = 2048) -> str:
    """Connect to an open port and return whatever banner text it yields.

    * HTTP-ish ports get an immediate ``GET /`` probe (they announce nothing).
    * Other ports are read passively first (SSH/FTP/SMTP greet on connect); if
      that yields nothing, we fall back to an HTTP probe to catch web servers on
      non-standard ports.

    Bytes are decoded as latin-1 (lossless for arbitrary binary handshakes) and
    truncated, so the result is always a safe, bounded string.
    """
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout
    )
    try:
        if port in HTTP_PORTS:
            writer.write(_http_probe(host))
            await writer.drain()

        data = await _read_some(reader, timeout, read_bytes)

        if not data and port not in HTTP_PORTS:
            writer.write(_http_probe(host))
            await writer.drain()
            data = await _read_some(reader, timeout, read_bytes)

        return data.decode("latin-1", errors="replace").strip()[:_MAX_BANNER]
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, asyncio.TimeoutError, TimeoutError):
            pass
