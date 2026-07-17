# Vantage

**Async network reconnaissance and vulnerability-flagging CLI.** Vantage scans
TCP ports, fingerprints the services it finds, and flags them against a bundled
dataset of well-known CVEs — all behind hard safety guardrails so it can't be
casually pointed at systems you don't own.

The concurrency, banner parsing, and CVE matching are implemented directly
(`asyncio` + regex + a small version comparator). There are **no external
scanning libraries** (no nmap wrapper) — the network work is real.

---

## What it does

- **Async TCP-connect port scanner** — target an IP, hostname, or CIDR range and
  a port list/range. Connections are bounded by a single semaphore (configurable
  concurrency) with a per-connection timeout, and each port is classified
  `open` / `closed` / `filtered`. Scan throughput (ports/sec) is reported.
- **Banner grabbing + version fingerprinting** — for open ports, Vantage grabs a
  service banner (passive read, plus an HTTP `GET` probe for web ports) and
  parses it through a **pluggable regex registry** (OpenSSH, Apache, nginx,
  vsftpd, MySQL/MariaDB, Postfix/Exim, Redis, IIS, and more) to extract product
  and version.
- **CVE matching** — a fingerprinted `product`+`version` is matched against a
  bundled local dataset (~40 well-known CVEs with version-range signatures) and
  flagged with CVE ID, CVSS-style severity, and a one-line description. The
  matcher depends only on a `CVEDataSource` interface, so the JSON dataset can be
  swapped for a live NVD source without touching the matching logic.
- **Safety guardrails** — by default only loopback + RFC1918 private ranges are
  scannable; anything else requires `--authorized` and prints a clear warning.
  Conservative rate-limit defaults, and every scan is logged to a local audit file.
- **Output** — a rich, color-coded terminal report, or `--output json` for a
  full structured result you can pipe into other tools.

---

## Install

Requires **Python 3.11+**.

```bash
# from the project root
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Unix:     source .venv/bin/activate

pip install -e .            # runtime only
pip install -e ".[dev]"     # + pytest for running the test suite
```

This installs the `vantage` console script (you can also run `python -m vantage`).

---

## Usage

```bash
# Scan localhost across a curated set of common ports (the default)
vantage scan 127.0.0.1

# Explicit ports (list and/or ranges)
vantage scan 192.168.1.10 -p 22,80,443,8000-8100

# A private /29 subnet, higher concurrency, tighter timeout
vantage scan 10.0.0.0/29 -c 200 -t 1.5

# Structured JSON for piping into other tools
vantage scan 127.0.0.1 -p 22,80,443 -o json | jq '.hosts[].ports[] | select(.state=="open")'

# Scanning a public target is blocked unless you assert authorization
vantage scan scanme.example.com --authorized
```

Key options for `vantage scan`:

| Option | Default | Meaning |
| --- | --- | --- |
| `-p, --ports` | common ports | Ports to scan: `22,80,443` or `1-1024`. |
| `-c, --concurrency` | `100` | Max simultaneous connections (semaphore bound). |
| `-t, --timeout` | `3.0` | Per-connection timeout in seconds. |
| `--min-delay` | `0.0` | Minimum delay before each connect (gentle rate limiting). |
| `--authorized` | off | Permit scanning targets outside private/loopback ranges. |
| `-o, --output` | `table` | `table` (rich) or `json` (pipeable). |
| `--no-banner` | off | Skip banner grabbing / fingerprinting. |
| `--no-cve` | off | Skip CVE matching. |
| `--audit-log` | `~/.vantage/audit.log` | Override the audit log path. |

### Demo run against localhost

For a self-contained demo you can stand up two throwaway local listeners — one
emitting an old OpenSSH banner, one an nginx HTTP response — and scan them:

```bash
# terminal 1 — start local listeners (127.0.0.1 only)
python - <<'PY'
import asyncio
SSH=b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.2\r\n"
HTTP=b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\nhi\n"
async def ssh(r,w): w.write(SSH); await w.drain(); w.close()
async def http(r,w):
    try: await asyncio.wait_for(r.read(1024),0.5)
    except asyncio.TimeoutError: pass
    w.write(HTTP); await w.drain(); w.close()
async def main():
    s=await asyncio.start_server(ssh,"127.0.0.1",2222)
    h=await asyncio.start_server(http,"127.0.0.1",8080)
    async with s,h: await asyncio.gather(s.serve_forever(),h.serve_forever())
asyncio.run(main())
PY

# terminal 2 — scan them
vantage scan 127.0.0.1 -p 2222,8080,9999
```

## Sample output

```text
                   Host: 127.0.0.1
┌──────┬───────┬─────────┬─────────┬─────────┬──────┐
│ Port │ State │ Latency │ Service │ Version │ CVEs │
├──────┼───────┼─────────┼─────────┼─────────┼──────┤
│ 2222 │ open  │  1.1 ms │ OpenSSH │ 8.2p1   │    3 │
│ 8080 │ open  │  0.8 ms │ nginx   │ 1.18.0  │    1 │
└──────┴───────┴─────────┴─────────┴─────────┴──────┘
                            Vulnerability findings
┌────────────────┬────────────────┬──────────┬──────┬─────────────────────────┐
│ Target         │ CVE            │ Severity │ CVSS │ Description              │
├────────────────┼────────────────┼──────────┼──────┼─────────────────────────┤
│ 127.0.0.1:2222 │ CVE-2023-38408 │ CRITICAL │  9.8 │ Remote code execution   │
│                │                │          │      │ in ssh-agent PKCS#11    │
│                │                │          │      │ forwarding.             │
│ 127.0.0.1:2222 │ CVE-2021-41617 │ HIGH     │  7.0 │ Privilege escalation    │
│                │                │          │      │ via AuthorizedKeys...   │
│ 127.0.0.1:8080 │ CVE-2021-23017 │ HIGH     │  7.7 │ Off-by-one heap write   │
│                │                │          │      │ in the DNS resolver.    │
│ 127.0.0.1:2222 │ CVE-2020-14145 │ MEDIUM   │  5.9 │ Observable discrepancy  │
│                │                │          │      │ (MITM at key exchange). │
└────────────────┴────────────────┴──────────┴──────┴─────────────────────────┘
Scanned 3 ports across 1 host(s) in 2.04s (50 ports/s) - 2 open, 4 CVE finding(s)
```

Severity is color-coded in a real terminal (Critical/High red, Medium yellow,
Low cyan). A blocked scan looks like this:

```text
$ vantage scan 8.8.8.8 -p 80
Refusing to scan the following target(s) without --authorized:
  - 8.8.8.8: public — blocked without --authorized

By default Vantage only scans localhost, loopback, and RFC1918 private ranges.
Re-run with --authorized ONLY for systems you own or are explicitly permitted
to test.
$ echo $?
3
```

---

## Architecture overview

`src/` layout, one responsibility per module. Data flows one direction: the
scanner produces a single `ScanResult` (pydantic), which the reporter renders.

```
src/vantage/
├── models.py        pydantic models + enums (PortState, Severity, ScanResult, …)
├── targets.py       port/CIDR parsing, network classification (allow-list)
├── scanner.py       async TCP-connect scan: semaphore, timeout, throughput
├── fingerprint.py   banner grabbing + pluggable regex fingerprint registry
├── cve.py           CVEDataSource interface, JSON source, matcher, version compare
├── guardrails.py    authorization policy + rate-limit defaults
├── audit.py         append-only JSONL scan log
├── report.py        rich table rendering + JSON export
├── cli.py           Typer CLI wiring the pipeline together
└── data/cve_db.json bundled CVE signatures (~40 entries)
```

Pipeline: **parse ports/targets → enforce guardrails → audit-log → async scan →
fingerprint open ports → match CVEs → render (table or JSON).**

Two design seams worth calling out:

- **Fingerprint registry** — `FINGERPRINTS` is a plain list of
  `(name, compiled regex, parser)` records. Add a service by calling
  `register(...)`; the match loop never changes.
- **CVE data source** — `match_cves()` depends on the `CVEDataSource` protocol,
  not on JSON. `LocalJSONSource` is today's implementation; a future
  `NVDSource` implementing the same `signatures_for(product)` method drops in
  without changing the matcher, models, or CLI.

Version comparison is dependency-free on purpose: real banners carry non-PEP440
versions (`8.2p1`, `10.3.24`) that `packaging.version` mishandles, so Vantage
tokenises into numeric/alpha runs and compares component-wise.

---

## Ethical use

**Vantage is a defensive/educational tool. Only scan systems you own or have
explicit, written permission to test.** Unauthorized port scanning and
vulnerability probing may be illegal in your jurisdiction.

The guardrails are non-negotiable parts of the tool, not optional extras:

1. **Private-by-default.** Without `--authorized`, Vantage refuses any target
   outside loopback (`127.0.0.0/8`, `::1`) and the RFC1918 private ranges
   (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Hostnames are resolved and
   classified by their resolved address; anything that won't resolve is treated
   as non-private and blocked. A blocked scan exits non-zero **before any packet
   is sent**.
2. **Explicit authorization + warning.** `--authorized` is required to scan
   anything else, and doing so prints a prominent warning that you must own or be
   permitted to test the target.
3. **Rate limiting by default.** Concurrency is capped (default 100, hard max
   500) and a `--min-delay` knob throttles connect rate, so Vantage isn't an
   aggressive scanner out of the box.
4. **Auditability.** Every invocation appends a JSON line to the audit log
   (timestamp, targets, port summary, rate-limit settings, and whether
   `--authorized` was used) so there is a durable local record of what was scanned.

The bundled CVE dataset is a small, curated set of well-known issues for
demonstration. It is **not** a substitute for an authoritative, up-to-date
vulnerability feed — treat findings as leads to verify, not as confirmed
exposure.

---

## Development

```bash
pip install -e ".[dev]"

# run the suite (all network I/O is mocked — no live targets required)
pytest

# with coverage (core scanning logic is ~100% covered)
pytest --cov=vantage --cov-report=term-missing
```

The test suite (143 tests) covers port-state classification, banner
parsing/fingerprinting against sample banner strings, CVE version-range matching,
the authorization guardrails (including "public IP blocked without
`--authorized`"), audit logging, and the CLI end to end. No test opens a real
socket.

## License

MIT.
