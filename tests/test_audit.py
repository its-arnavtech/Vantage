"""Tests for audit logging."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from vantage.audit import build_entry, log_scan
from vantage.audit import _summarize_ports
from vantage.models import ScanConfig


def _config(ports):
    return ScanConfig(ports=ports, concurrency=100, timeout=3.0, authorized=True)


class TestSummarizePorts:
    def test_small_list_verbatim(self):
        assert _summarize_ports([22, 80, 443]) == "22,80,443"

    def test_large_list_summarized(self):
        ports = list(range(1, 101))
        summary = _summarize_ports(ports)
        assert summary == "100 ports [1-100]"

    def test_empty(self):
        assert _summarize_ports([]) == "none"


class TestBuildEntry:
    def test_fields(self):
        ts = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        entry = build_entry(["10.0.0.1"], _config([22, 80]), timestamp=ts)
        assert entry["targets"] == ["10.0.0.1"]
        assert entry["port_count"] == 2
        assert entry["authorized"] is True
        assert entry["timestamp"] == ts.isoformat()


class TestLogScan:
    def test_appends_jsonl(self, tmp_path):
        log_path = tmp_path / "audit.log"
        log_scan(["10.0.0.1"], _config([22]), path=log_path)
        log_scan(["10.0.0.2"], _config([80]), path=log_path)

        lines = log_path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        first = json.loads(lines[0])
        assert first["targets"] == ["10.0.0.1"]

    def test_creates_parent_dir(self, tmp_path):
        log_path = tmp_path / "nested" / "dir" / "audit.log"
        returned = log_scan(["127.0.0.1"], _config([22]), path=log_path)
        assert returned == log_path
        assert log_path.exists()

    def test_returns_none_on_unwritable(self, tmp_path):
        # Point the log at a path whose parent is a file, so mkdir/open fails.
        blocker = tmp_path / "iam_a_file"
        blocker.write_text("x", encoding="utf-8")
        log_path = blocker / "audit.log"
        assert log_scan(["127.0.0.1"], _config([22]), path=log_path) is None
