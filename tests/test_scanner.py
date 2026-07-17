"""Tests for port-state classification — all network I/O mocked."""

from __future__ import annotations

import asyncio

import pytest

from vantage.models import PortState, ScanConfig
from vantage.scanner import scan_host, scan_hosts, scan_port, throughput
from tests.conftest import (
    FakeWriter,
    make_reader,
    open_connection_raising,
    open_connection_returning,
)


async def _run_scan_port(monkeypatch, opener, port=80):
    monkeypatch.setattr(asyncio, "open_connection", opener)
    sem = asyncio.Semaphore(1)
    return await scan_port("127.0.0.1", port, sem, timeout=1.0)


class TestScanPort:
    async def test_open(self, monkeypatch):
        opener = open_connection_returning(make_reader(), FakeWriter())
        result = await _run_scan_port(monkeypatch, opener)
        assert result.state is PortState.OPEN
        assert result.latency_ms is not None

    async def test_closed_on_refused(self, monkeypatch):
        opener = open_connection_raising(ConnectionRefusedError())
        result = await _run_scan_port(monkeypatch, opener)
        assert result.state is PortState.CLOSED

    async def test_filtered_on_timeout(self, monkeypatch):
        opener = open_connection_raising(asyncio.TimeoutError())
        result = await _run_scan_port(monkeypatch, opener)
        assert result.state is PortState.FILTERED

    async def test_filtered_on_oserror(self, monkeypatch):
        opener = open_connection_raising(OSError("no route to host"))
        result = await _run_scan_port(monkeypatch, opener)
        assert result.state is PortState.FILTERED

    async def test_writer_closed_after_open(self, monkeypatch):
        writer = FakeWriter()
        opener = open_connection_returning(make_reader(), writer)
        await _run_scan_port(monkeypatch, opener)
        assert writer.closed is True

    async def test_real_timeout_via_slow_connect(self, monkeypatch):
        async def slow_open(host, port, *a, **k):
            await asyncio.sleep(1.0)
            return make_reader(), FakeWriter()

        monkeypatch.setattr(asyncio, "open_connection", slow_open)
        sem = asyncio.Semaphore(1)
        result = await scan_port("127.0.0.1", 80, sem, timeout=0.01)
        assert result.state is PortState.FILTERED

    async def test_min_delay_respected(self, monkeypatch):
        opener = open_connection_returning(make_reader(), FakeWriter())
        monkeypatch.setattr(asyncio, "open_connection", opener)
        loop = asyncio.get_event_loop()
        sem = asyncio.Semaphore(1)
        start = loop.time()
        await scan_port("127.0.0.1", 80, sem, timeout=1.0, min_delay=0.05)
        assert loop.time() - start >= 0.05


class TestScanHostAndHosts:
    async def test_scan_host_mixed_states(self, monkeypatch):
        async def opener(host, port, *a, **k):
            if port == 80:
                return make_reader(), FakeWriter()
            raise ConnectionRefusedError()

        monkeypatch.setattr(asyncio, "open_connection", opener)
        config = ScanConfig(ports=[22, 80, 443], concurrency=10, timeout=1.0)
        result = await scan_host("127.0.0.1", config.ports, asyncio.Semaphore(10), config)

        states = {p.port: p.state for p in result.ports}
        assert states[80] is PortState.OPEN
        assert states[22] is PortState.CLOSED
        assert states[443] is PortState.CLOSED
        # ports returned in ascending order
        assert [p.port for p in result.ports] == [22, 80, 443]

    async def test_scan_hosts_returns_elapsed(self, monkeypatch):
        opener = open_connection_returning(make_reader(), FakeWriter())
        monkeypatch.setattr(asyncio, "open_connection", opener)
        config = ScanConfig(ports=[80, 443], concurrency=5, timeout=1.0)
        hosts, elapsed = await scan_hosts(["10.0.0.1", "10.0.0.2"], config)
        assert len(hosts) == 2
        assert all(p.state is PortState.OPEN for h in hosts for p in h.ports)
        assert elapsed >= 0


class TestThroughput:
    def test_normal(self):
        assert throughput(100, 2.0) == 50.0

    def test_zero_elapsed(self):
        assert throughput(100, 0.0) == 0.0

    def test_negative_elapsed(self):
        assert throughput(100, -1.0) == 0.0
