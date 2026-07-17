"""Shared fixtures and network fakes.

No test touches a real socket: :class:`FakeWriter` and ``fed_reader`` stand in
for ``asyncio.open_connection``'s return values, and tests monkeypatch
``asyncio.open_connection`` to inject them.
"""

from __future__ import annotations

import asyncio

import pytest


class FakeWriter:
    """Minimal asyncio.StreamWriter stand-in that records what was written."""

    def __init__(self) -> None:
        self.buffer = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.buffer += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    def get_extra_info(self, *args, **kwargs):
        return None


def make_reader(data: bytes = b"") -> asyncio.StreamReader:
    """A StreamReader pre-loaded with ``data`` and EOF."""
    reader = asyncio.StreamReader()
    if data:
        reader.feed_data(data)
    reader.feed_eof()
    return reader


def open_connection_returning(reader: asyncio.StreamReader, writer: FakeWriter):
    """Build a fake ``open_connection`` coroutine yielding the given endpoints."""

    async def _open(host, port, *args, **kwargs):
        return reader, writer

    return _open


def open_connection_raising(exc: BaseException):
    """Build a fake ``open_connection`` that raises ``exc``."""

    async def _open(host, port, *args, **kwargs):
        raise exc

    return _open


@pytest.fixture
def fake_writer() -> FakeWriter:
    return FakeWriter()


# Sample banner strings for fingerprint tests — captured-style, no sockets.
SAMPLE_BANNERS: dict[str, tuple[str, str, str | None]] = {
    # key: (banner, expected_product, expected_version)
    "openssh": ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.2", "OpenSSH", "8.2p1"),
    "dropbear": ("SSH-2.0-dropbear_2019.78", "Dropbear", "2019.78"),
    "nginx": (
        "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\n\r\n",
        "nginx",
        "1.18.0",
    ),
    "apache": (
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n",
        "Apache",
        "2.4.49",
    ),
    "lighttpd": (
        "HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.45\r\n\r\n",
        "lighttpd",
        "1.4.45",
    ),
    "iis": (
        "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/8.5\r\n\r\n",
        "Microsoft-IIS",
        "8.5",
    ),
    "vsftpd": ("220 (vsFTPd 2.3.4)", "vsftpd", "2.3.4"),
    "proftpd": ("220 ProFTPD 1.3.5 Server ready.", "ProFTPD", "1.3.5"),
    "exim": ("220 mail.example.com ESMTP Exim 4.89 Mon, 01 Jan 2024", "Exim", "4.89"),
    "sendmail": ("220 mail ESMTP Sendmail 8.14.4; Mon", "Sendmail", "8.14.4"),
    "postfix": ("220 mail.example.com ESMTP Postfix (Ubuntu)", "Postfix", None),
    "mariadb": (
        "J\x00\x00\x00\n5.5.5-10.3.24-MariaDB-1\x00mysql_native_password\x00",
        "MariaDB",
        "10.3.24",
    ),
    "mysql": (
        "J\x00\x00\x00\n5.7.33\x00abcd\x00mysql_native_password\x00",
        "MySQL",
        "5.7.33",
    ),
    "redis": ("# Server\r\nredis_version:6.0.9\r\n", "Redis", "6.0.9"),
}


@pytest.fixture
def sample_banners() -> dict[str, tuple[str, str, str | None]]:
    return SAMPLE_BANNERS
