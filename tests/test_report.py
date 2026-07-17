"""Tests for JSON export and rich rendering."""

from __future__ import annotations

from datetime import datetime, timezone
from io import StringIO

from rich.console import Console

from vantage.models import (
    CVEMatch,
    HostResult,
    PortResult,
    PortState,
    ScanConfig,
    ScanResult,
    ServiceInfo,
    Severity,
)
from vantage.report import SEVERITY_STYLE, render_report, severity_text, to_json


def _sample_result() -> ScanResult:
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    port = PortResult(
        port=21,
        state=PortState.OPEN,
        latency_ms=1.2,
        service=ServiceInfo(product="vsftpd", version="2.3.4", protocol="ftp"),
        cves=[
            CVEMatch(
                cve_id="CVE-2011-2523",
                severity=Severity.CRITICAL,
                cvss=9.8,
                description="Backdoor in vsftpd 2.3.4.",
                product="vsftpd",
                version_spec="== 2.3.4",
            )
        ],
    )
    closed = PortResult(port=22, state=PortState.CLOSED)
    host = HostResult(host="127.0.0.1", ports=[port, closed])
    config = ScanConfig(ports=[21, 22], concurrency=100, timeout=3.0)
    return ScanResult(
        targets=["127.0.0.1"],
        started_at=now,
        finished_at=now,
        duration_s=0.5,
        ports_scanned=2,
        throughput_pps=4.0,
        hosts=[host],
        config=config,
    )


class TestJson:
    def test_round_trips(self):
        result = _sample_result()
        payload = to_json(result)
        restored = ScanResult.model_validate_json(payload)
        assert restored.hosts[0].host == "127.0.0.1"
        assert restored.hosts[0].ports[0].cves[0].cve_id == "CVE-2011-2523"

    def test_aggregates(self):
        result = _sample_result()
        assert result.total_open == 1
        assert result.total_cves == 1

    def test_is_indented_json(self):
        payload = to_json(_sample_result())
        assert payload.lstrip().startswith("{")
        assert "\n" in payload  # indented, not single-line


class TestSeverityText:
    def test_style_mapping(self):
        assert severity_text(Severity.CRITICAL).style == SEVERITY_STYLE[Severity.CRITICAL]
        assert severity_text(Severity.LOW).style == SEVERITY_STYLE[Severity.LOW]

    def test_label_uppercased(self):
        assert severity_text(Severity.HIGH).plain == "HIGH"


class TestRenderReport:
    def test_renders_without_error_and_includes_finding(self):
        buffer = StringIO()
        console = Console(file=buffer, width=120, force_terminal=False)
        render_report(_sample_result(), console)
        out = buffer.getvalue()
        assert "127.0.0.1" in out
        assert "CVE-2011-2523" in out
        assert "vsftpd" in out
        assert "ports/s" in out

    def test_no_open_ports_message(self):
        result = _sample_result()
        result.hosts[0].ports = [PortResult(port=22, state=PortState.CLOSED)]
        buffer = StringIO()
        console = Console(file=buffer, width=120, force_terminal=False)
        render_report(result, console)
        assert "no open ports" in buffer.getvalue()
