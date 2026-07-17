"""Tests for the authorization guardrail — the safety-critical logic.

A fake resolver (identity, or one that raises) stands in for DNS so nothing
touches the network. The headline case: public targets are blocked without
--authorized.
"""

from __future__ import annotations

import socket

import pytest

from vantage.guardrails import (
    MAX_CONCURRENCY,
    authorize,
    block_message,
    clamp_concurrency,
)


def identity(host: str) -> str:
    return host


def resolves_to(mapping: dict[str, str]):
    def _resolver(host: str) -> str:
        return mapping[host]

    return _resolver


class TestAuthorizationBlocking:
    def test_public_ip_blocked_without_authorized(self):
        decision = authorize(["8.8.8.8"], authorized=False, resolver=identity)
        assert decision.is_blocked is True
        assert decision.blocked[0].host == "8.8.8.8"

    def test_public_ip_allowed_with_authorized(self):
        decision = authorize(["8.8.8.8"], authorized=True, resolver=identity)
        assert decision.is_blocked is False
        assert decision.needs_warning is True

    @pytest.mark.parametrize(
        "ip", ["127.0.0.1", "10.0.0.5", "172.16.3.4", "172.31.0.1", "192.168.1.10"]
    )
    def test_private_allowed_by_default(self, ip):
        decision = authorize([ip], authorized=False, resolver=identity)
        assert decision.is_blocked is False
        assert decision.needs_warning is False

    def test_boundary_172_32_is_public(self):
        # 172.32/12 is OUTSIDE RFC1918 (172.16/12) -> must be blocked by default.
        decision = authorize(["172.32.0.1"], authorized=False, resolver=identity)
        assert decision.is_blocked is True

    def test_localhost_hostname_allowed(self):
        resolver = resolves_to({"localhost": "127.0.0.1"})
        decision = authorize(["localhost"], authorized=False, resolver=resolver)
        assert decision.is_blocked is False

    def test_public_hostname_blocked(self):
        resolver = resolves_to({"example.com": "93.184.216.34"})
        decision = authorize(["example.com"], authorized=False, resolver=resolver)
        assert decision.is_blocked is True

    def test_mixed_targets_block_if_any_public(self):
        decision = authorize(
            ["127.0.0.1", "8.8.8.8"], authorized=False, resolver=identity
        )
        assert decision.is_blocked is True
        assert {h.host for h in decision.blocked} == {"8.8.8.8"}
        assert {h.host for h in decision.permitted_hosts} == {"127.0.0.1"}


class TestUnresolvable:
    def test_unresolved_blocked_without_authorized(self):
        def raiser(host):
            raise socket.gaierror("name resolution failed")

        decision = authorize(["nope.invalid"], authorized=False, resolver=raiser)
        assert decision.is_blocked is True
        assert decision.blocked[0].ip is None

    def test_unresolved_allowed_with_authorized(self):
        def raiser(host):
            raise socket.gaierror("name resolution failed")

        decision = authorize(["nope.invalid"], authorized=True, resolver=raiser)
        assert decision.is_blocked is False


class TestBlockMessage:
    def test_mentions_authorized_flag(self):
        decision = authorize(["8.8.8.8"], authorized=False, resolver=identity)
        msg = block_message(decision)
        assert "--authorized" in msg
        assert "8.8.8.8" in msg


class TestClampConcurrency:
    def test_floor(self):
        assert clamp_concurrency(0) == 1
        assert clamp_concurrency(-5) == 1

    def test_ceiling(self):
        assert clamp_concurrency(10_000) == MAX_CONCURRENCY

    def test_passthrough(self):
        assert clamp_concurrency(50) == 50
