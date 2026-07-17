"""Pydantic data models and enums shared across Vantage.

Everything the scanner produces flows into :class:`ScanResult`, which is the
single JSON-serializable object the CLI renders or exports. Keeping the schema
in one place means the ``--output json`` payload and the rich table are always
derived from the same source of truth.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class PortState(str, Enum):
    """Result of classifying a single TCP connect attempt."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


class Severity(str, Enum):
    """CVSS-style qualitative severity buckets."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Higher is more severe — used for sorting findings."""
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.UNKNOWN: 0,
        }
        return order[self]


class ServiceInfo(BaseModel):
    """A fingerprinted service on an open port."""

    product: str
    version: str | None = None
    protocol: str | None = None
    raw_banner: str | None = None


class CVEMatch(BaseModel):
    """A CVE signature that matched a fingerprinted service+version."""

    cve_id: str
    severity: Severity = Severity.UNKNOWN
    cvss: float | None = None
    description: str
    product: str
    version_spec: str | None = None


class PortResult(BaseModel):
    """The full result for a single scanned port."""

    port: int
    state: PortState
    latency_ms: float | None = None
    service: ServiceInfo | None = None
    cves: list[CVEMatch] = Field(default_factory=list)


class HostResult(BaseModel):
    """All port results for a single host."""

    host: str
    ports: list[PortResult] = Field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state is PortState.OPEN]


class ScanConfig(BaseModel):
    """The effective configuration a scan ran with (echoed into results/audit)."""

    ports: list[int]
    concurrency: int
    timeout: float
    min_delay: float = 0.0
    authorized: bool = False
    do_banner: bool = True
    do_cve: bool = True


class ScanResult(BaseModel):
    """Top-level, JSON-serializable result for an entire scan invocation."""

    targets: list[str]
    started_at: datetime
    finished_at: datetime
    duration_s: float
    ports_scanned: int
    throughput_pps: float
    hosts: list[HostResult] = Field(default_factory=list)
    config: ScanConfig

    @property
    def total_open(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)

    @property
    def total_cves(self) -> int:
        return sum(len(p.cves) for h in self.hosts for p in h.ports)
