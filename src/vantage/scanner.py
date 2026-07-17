"""Async TCP-connect port scanner.

Concurrency is real: every (host, port) pair becomes a coroutine, all bounded by
a single :class:`asyncio.Semaphore` so the number of simultaneous sockets never
exceeds ``concurrency``. A per-connection timeout and an optional ``min_delay``
provide the rate-limiting knobs.

The scanner's job is strictly *state classification* — it opens a connection,
decides open/closed/filtered, and closes. Banner grabbing (which re-connects to
open ports) lives in :mod:`vantage.fingerprint` so each concern stays
independently testable without handing a live socket between modules.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence

from vantage.models import HostResult, PortResult, PortState, ScanConfig


async def scan_port(
    host: str,
    port: int,
    sem: asyncio.Semaphore,
    timeout: float,
    min_delay: float = 0.0,
) -> PortResult:
    """Classify a single TCP port via a connect attempt.

    * connect succeeds        -> :attr:`PortState.OPEN`
    * connection refused      -> :attr:`PortState.CLOSED`
    * timeout / unreachable   -> :attr:`PortState.FILTERED`
    """
    async with sem:
        if min_delay > 0:
            await asyncio.sleep(min_delay)

        start = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (asyncio.TimeoutError, TimeoutError):
            return PortResult(port=port, state=PortState.FILTERED)
        except ConnectionRefusedError:
            latency = (time.perf_counter() - start) * 1000
            return PortResult(port=port, state=PortState.CLOSED, latency_ms=round(latency, 2))
        except OSError:
            # No route to host, network unreachable, etc. — treat as filtered.
            return PortResult(port=port, state=PortState.FILTERED)
        else:
            latency = (time.perf_counter() - start) * 1000
            return PortResult(port=port, state=PortState.OPEN, latency_ms=round(latency, 2))
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, asyncio.TimeoutError, TimeoutError):
                    pass


async def scan_host(
    host: str,
    ports: Sequence[int],
    sem: asyncio.Semaphore,
    config: ScanConfig,
) -> HostResult:
    """Scan every port on a single host, preserving ascending port order."""
    tasks = [
        scan_port(host, port, sem, config.timeout, config.min_delay) for port in ports
    ]
    results = await asyncio.gather(*tasks)
    results.sort(key=lambda r: r.port)
    return HostResult(host=host, ports=results)


async def scan_hosts(
    hosts: Sequence[str],
    config: ScanConfig,
) -> tuple[list[HostResult], float]:
    """Scan all hosts under a shared concurrency budget.

    Returns the per-host results and the elapsed wall-clock seconds so callers
    can compute throughput. A single shared semaphore across all hosts means the
    global in-flight connection count is capped at ``config.concurrency``
    regardless of how many hosts are targeted.
    """
    sem = asyncio.Semaphore(config.concurrency)
    start = time.perf_counter()
    host_results = await asyncio.gather(
        *(scan_host(host, config.ports, sem, config) for host in hosts)
    )
    elapsed = time.perf_counter() - start
    return list(host_results), elapsed


def throughput(ports_scanned: int, elapsed_s: float) -> float:
    """Ports scanned per second (0.0 when no measurable time elapsed)."""
    if elapsed_s <= 0:
        return 0.0
    return round(ports_scanned / elapsed_s, 2)
