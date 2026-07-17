"""End-to-end CLI tests via Typer's CliRunner (network mocked).

These exercise the wiring in cli.py — most importantly, that a public target is
blocked at the CLI boundary without --authorized.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from vantage.cli import app
from vantage.models import HostResult, PortResult, PortState

runner = CliRunner()


def _patch_scan(monkeypatch, banner: str, port: int = 80):
    """Replace the network-touching calls in the CLI with canned data."""

    async def fake_scan_hosts(hosts, config):
        results = [
            HostResult(
                host=h,
                ports=[PortResult(port=port, state=PortState.OPEN, latency_ms=1.0)],
            )
            for h in hosts
        ]
        return results, 0.01

    async def fake_grab(host, p, timeout, read_bytes=2048):
        return banner

    monkeypatch.setattr("vantage.cli.scan_hosts", fake_scan_hosts)
    monkeypatch.setattr("vantage.cli.grab_banner", fake_grab)


class TestGuardrailAtCli:
    def test_public_blocked_without_authorized(self):
        result = runner.invoke(app, ["scan", "8.8.8.8"])
        assert result.exit_code == 3

    def test_public_allowed_with_authorized(self, monkeypatch, tmp_path):
        _patch_scan(monkeypatch, "SSH-2.0-OpenSSH_8.2p1")
        result = runner.invoke(
            app,
            ["scan", "8.8.8.8", "-p", "22", "--authorized",
             "-o", "json", "--audit-log", str(tmp_path / "a.log")],
        )
        assert result.exit_code == 0


class TestInvalidInput:
    def test_bad_ports_exit_2(self):
        result = runner.invoke(app, ["scan", "127.0.0.1", "-p", "not-ports"])
        assert result.exit_code == 2

    def test_bad_output_format_exit_2(self):
        result = runner.invoke(app, ["scan", "127.0.0.1", "-o", "xml"])
        assert result.exit_code == 2


class TestJsonOutput:
    def test_json_scan_with_cve_match(self, monkeypatch, tmp_path):
        _patch_scan(monkeypatch, "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
        result = runner.invoke(
            app,
            ["scan", "127.0.0.1", "-p", "80", "-o", "json",
             "--audit-log", str(tmp_path / "a.log")],
        )
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        port = data["hosts"][0]["ports"][0]
        assert port["service"]["product"] == "nginx"
        assert port["service"]["version"] == "1.18.0"
        # nginx 1.18.0 is in range for CVE-2021-23017 (<= 1.20.0)
        cve_ids = [c["cve_id"] for c in port["cves"]]
        assert "CVE-2021-23017" in cve_ids

    def test_audit_log_written(self, monkeypatch, tmp_path):
        _patch_scan(monkeypatch, "SSH-2.0-OpenSSH_9.9p1")
        log_path = tmp_path / "audit.log"
        runner.invoke(
            app,
            ["scan", "10.0.0.1", "-p", "22", "-o", "json",
             "--audit-log", str(log_path)],
        )
        assert log_path.exists()
        entry = json.loads(log_path.read_text(encoding="utf-8").strip())
        assert entry["targets"] == ["10.0.0.1"]

    def test_no_cve_flag_skips_matching(self, monkeypatch, tmp_path):
        _patch_scan(monkeypatch, "220 (vsFTPd 2.3.4)", port=21)
        result = runner.invoke(
            app,
            ["scan", "127.0.0.1", "-p", "21", "-o", "json", "--no-cve",
             "--audit-log", str(tmp_path / "a.log")],
        )
        assert result.exit_code == 0
        data = json.loads(result.stdout)
        assert data["hosts"][0]["ports"][0]["cves"] == []


class TestVersionCommand:
    def test_version(self):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "vantage" in result.stdout
