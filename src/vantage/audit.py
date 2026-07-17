"""Append-only audit logging of every scan invocation.

Each scan writes one JSON line (timestamp, targets, port summary, rate-limit
settings, and whether --authorized was used) so there is a durable local record
of what was scanned and when. Logging never raises into the scan path: if the
log location is unwritable we return ``None`` rather than aborting the scan.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from vantage.models import ScanConfig

DEFAULT_AUDIT_PATH = Path.home() / ".vantage" / "audit.log"


def _summarize_ports(ports: list[int]) -> str:
    """Compact human summary of a port set for the audit line."""
    if not ports:
        return "none"
    if len(ports) <= 10:
        return ",".join(str(p) for p in ports)
    return f"{len(ports)} ports [{min(ports)}-{max(ports)}]"


def build_entry(
    targets: list[str],
    config: ScanConfig,
    timestamp: datetime | None = None,
) -> dict:
    """Build the audit record (separated out so it is easy to test)."""
    ts = timestamp or datetime.now(timezone.utc)
    return {
        "timestamp": ts.isoformat(),
        "targets": targets,
        "port_count": len(config.ports),
        "port_summary": _summarize_ports(config.ports),
        "concurrency": config.concurrency,
        "timeout": config.timeout,
        "min_delay": config.min_delay,
        "authorized": config.authorized,
    }


def log_scan(
    targets: list[str],
    config: ScanConfig,
    path: str | Path | None = None,
    timestamp: datetime | None = None,
) -> Path | None:
    """Append one audit line. Returns the path written, or ``None`` on failure."""
    target_path = Path(path) if path else DEFAULT_AUDIT_PATH
    entry = build_entry(targets, config, timestamp)
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with target_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return target_path
    except OSError:
        return None
