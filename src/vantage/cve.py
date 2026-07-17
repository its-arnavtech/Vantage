"""CVE matching against a pluggable data source.

The matching logic (:func:`match_cves`) depends only on the
:class:`CVEDataSource` protocol, never on where the signatures come from. Today
that's :class:`LocalJSONSource` reading a bundled JSON file; swapping in a live
NVD-backed source later means implementing the same ``signatures_for`` method —
no change to the matcher, the models, or the CLI.

Version comparison is intentionally dependency-free. ``packaging.version`` is
avoided because real service banners carry non-PEP440 versions (e.g. OpenSSH
``8.2p1``, MariaDB ``10.3.24``) that it mangles or rejects. Instead we tokenise
into numeric/alpha runs and compare component-wise.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from vantage.models import CVEMatch, ServiceInfo, Severity

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "data" / "cve_db.json"

_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")


def version_key(version: str) -> tuple[tuple[int, object], ...]:
    """Turn a version string into a lexicographically comparable key.

    ``"8.2p1"`` -> ``((1, 8), (1, 2), (0, "p"), (1, 1))``. Numeric runs sort as
    integers and outrank alpha runs at the same position, so ``8.2p1 > 8.2`` and
    ``1.0.1 > 1.0a``.
    """
    key: list[tuple[int, object]] = []
    for token in _TOKEN_RE.findall(version):
        if token.isdigit():
            key.append((1, int(token)))
        else:
            key.append((0, token.lower()))
    return tuple(key)


def _cmp(a: str, b: str) -> int:
    ka, kb = version_key(a), version_key(b)
    return (ka > kb) - (ka < kb)


_OPS = {
    ">=": lambda c: c >= 0,
    ">": lambda c: c > 0,
    "<=": lambda c: c <= 0,
    "<": lambda c: c < 0,
    "==": lambda c: c == 0,
    "!=": lambda c: c != 0,
}


def satisfies(version: str, constraints: dict[str, str]) -> bool:
    """True if ``version`` meets every operator constraint (logical AND).

    An empty constraint set means "all versions of this product are affected".
    """
    for op, target in constraints.items():
        if op not in _OPS:
            raise ValueError(f"unknown version operator: {op!r}")
        if not _OPS[op](_cmp(version, target)):
            return False
    return True


def _format_constraints(constraints: dict[str, str]) -> str:
    if not constraints:
        return "all versions"
    return ", ".join(f"{op} {ver}" for op, ver in constraints.items())


class CVESignature(BaseModel):
    """One CVE-to-version-range signature from the dataset."""

    cve_id: str
    product: str
    severity: Severity = Severity.UNKNOWN
    cvss: float | None = None
    description: str
    constraints: dict[str, str] = {}


class CVEDataSource(Protocol):
    """The seam that lets the matcher be backed by JSON today, NVD tomorrow."""

    def signatures_for(self, product: str) -> list[CVESignature]:
        """Return all signatures for a product (case-insensitive)."""
        ...


class LocalJSONSource:
    """A :class:`CVEDataSource` backed by a bundled JSON file."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_DB_PATH
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self._by_product: dict[str, list[CVESignature]] = {}
        for entry in raw:
            sig = CVESignature(**entry)
            self._by_product.setdefault(sig.product.lower(), []).append(sig)

    def signatures_for(self, product: str) -> list[CVESignature]:
        return self._by_product.get(product.lower(), [])

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_product.values())


def match_cves(service: ServiceInfo | None, source: CVEDataSource) -> list[CVEMatch]:
    """Flag every CVE whose signature matches ``service``.

    Signatures with no version constraints match on product alone (useful when a
    banner reveals the product but not the version). Results are sorted most
    severe first, then by CVE id.
    """
    if service is None or not service.product:
        return []

    matches: list[CVEMatch] = []
    for sig in source.signatures_for(service.product):
        if not sig.constraints:
            matched = True
        elif service.version is None:
            matched = False
        else:
            matched = satisfies(service.version, sig.constraints)

        if matched:
            matches.append(
                CVEMatch(
                    cve_id=sig.cve_id,
                    severity=sig.severity,
                    cvss=sig.cvss,
                    description=sig.description,
                    product=service.product,
                    version_spec=_format_constraints(sig.constraints),
                )
            )

    matches.sort(key=lambda m: (-m.severity.rank, m.cve_id))
    return matches
