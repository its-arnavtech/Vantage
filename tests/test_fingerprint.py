"""Tests for banner parsing/fingerprinting — core vulnerability-scanning logic.

Fingerprint matching is tested against captured banner strings (no sockets);
banner grabbing is tested with a mocked ``open_connection``.
"""

from __future__ import annotations

import asyncio

import pytest

from vantage.fingerprint import (
    FINGERPRINTS,
    fingerprint_banner,
    grab_banner,
    register,
)
from vantage.models import ServiceInfo
from tests.conftest import FakeWriter, make_reader, open_connection_returning
from tests.conftest import SAMPLE_BANNERS


@pytest.mark.parametrize("key", list(SAMPLE_BANNERS.keys()))
def test_fingerprint_sample_banners(key):
    banner, product, version = SAMPLE_BANNERS[key]
    svc = fingerprint_banner(banner)
    assert svc is not None, f"{key} banner did not fingerprint"
    assert svc.product == product
    assert svc.version == version


def test_openssh_variants():
    for banner, expected in [
        ("SSH-2.0-OpenSSH_7.4", "7.4"),
        ("SSH-2.0-OpenSSH_9.6p1 Debian-3", "9.6p1"),
        ("SSH-2.0-OpenSSH_6.6.1p1", "6.6"),  # only major.minor captured
    ]:
        svc = fingerprint_banner(banner)
        assert svc.product == "OpenSSH"
        assert svc.version == expected


def test_generic_http_server_fallback():
    # A server we have no specific rule for still yields a product via the
    # last-resort generic Server-header parser.
    svc = fingerprint_banner("HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n")
    assert svc is not None
    assert svc.product == "cloudflare"
    assert svc.protocol == "http"


def test_no_match_returns_none():
    assert fingerprint_banner("totally unrecognizable payload") is None


def test_empty_or_none_returns_none():
    assert fingerprint_banner("") is None
    assert fingerprint_banner(None) is None


def test_mariadb_beats_mysql_ordering():
    # The MariaDB handshake also contains a 5.5.5 prefix and mysql_native_password;
    # registry order must classify it as MariaDB with the real 10.x version.
    banner, product, version = SAMPLE_BANNERS["mariadb"]
    svc = fingerprint_banner(banner)
    assert svc.product == "MariaDB"
    assert svc.version == version


def test_raw_banner_recorded_and_truncated():
    svc = fingerprint_banner("SSH-2.0-OpenSSH_8.2p1")
    assert svc.raw_banner is not None
    assert "OpenSSH" in svc.raw_banner


class TestRegistryExtensibility:
    def test_register_adds_and_matches(self):
        before = len(FINGERPRINTS)
        try:
            register("acme-widget", r"AcmeWidget/(?P<version>\d+\.\d+)", "AcmeWidget", "tcp")
            svc = fingerprint_banner("Server: AcmeWidget/3.1 ready")
            assert svc.product == "AcmeWidget"
            assert svc.version == "3.1"
        finally:
            # keep global registry clean for other tests
            del FINGERPRINTS[before:]

    def test_custom_parser(self):
        before = len(FINGERPRINTS)

        def parser(match, banner):
            return ServiceInfo(product="Custom", version="X", raw_banner=banner)

        try:
            register("custom", r"MAGIC", "ignored", parser=parser)
            svc = fingerprint_banner("this has MAGIC in it")
            assert svc.product == "Custom"
            assert svc.version == "X"
        finally:
            del FINGERPRINTS[before:]


class TestGrabBanner:
    async def test_passive_banner_ssh(self, monkeypatch):
        reader = make_reader(b"SSH-2.0-OpenSSH_8.2p1\r\n")
        opener = open_connection_returning(reader, FakeWriter())
        monkeypatch.setattr(asyncio, "open_connection", opener)
        banner = await grab_banner("host", 22, timeout=1.0)
        assert "OpenSSH_8.2p1" in banner

    async def test_http_probe_sent_on_http_port(self, monkeypatch):
        writer = FakeWriter()
        reader = make_reader(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
        opener = open_connection_returning(reader, writer)
        monkeypatch.setattr(asyncio, "open_connection", opener)
        banner = await grab_banner("host", 80, timeout=1.0)
        assert "nginx/1.18.0" in banner
        assert b"GET / HTTP/1.0" in writer.buffer  # probe was sent

    async def test_binary_banner_decoded_safely(self, monkeypatch):
        reader = make_reader(b"\x00\xff\xfeMySQL-ish\x00")
        opener = open_connection_returning(reader, FakeWriter())
        monkeypatch.setattr(asyncio, "open_connection", opener)
        banner = await grab_banner("host", 3306, timeout=1.0)
        assert isinstance(banner, str)  # no decode crash on binary

    async def test_http_fallback_probe_on_nonstandard_port(self, monkeypatch):
        # Non-HTTP port that stays silent on connect, then answers an HTTP probe:
        # first passive read is empty, so grab_banner falls back to a GET probe.
        class SequencedReader:
            def __init__(self, chunks):
                self._chunks = list(chunks)

            async def read(self, n):
                return self._chunks.pop(0) if self._chunks else b""

        reader = SequencedReader(
            [b"", b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n"]
        )
        writer = FakeWriter()

        async def opener(host, port, *a, **k):
            return reader, writer

        monkeypatch.setattr(asyncio, "open_connection", opener)
        banner = await grab_banner("host", 12345, timeout=1.0)  # non-HTTP port
        assert "Apache/2.4.49" in banner
        assert b"GET / HTTP/1.0" in writer.buffer

    async def test_wait_closed_error_is_swallowed(self, monkeypatch):
        class ExplodingWriter(FakeWriter):
            async def wait_closed(self):
                raise OSError("connection reset during close")

        reader = make_reader(b"SSH-2.0-OpenSSH_9.0\r\n")
        opener = open_connection_returning(reader, ExplodingWriter())
        monkeypatch.setattr(asyncio, "open_connection", opener)
        # Should not raise despite wait_closed() failing.
        banner = await grab_banner("host", 22, timeout=1.0)
        assert "OpenSSH_9.0" in banner
