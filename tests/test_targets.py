"""Tests for port/target parsing and network classification."""

from __future__ import annotations

import socket

import pytest

from vantage.targets import (
    MAX_EXPANDED_HOSTS,
    TargetError,
    expand_targets,
    is_allowed,
    parse_ports,
    resolve_host,
)


class TestParsePorts:
    def test_single_and_list(self):
        assert parse_ports("22,80,443") == [22, 80, 443]

    def test_range(self):
        assert parse_ports("8000-8002") == [8000, 8001, 8002]

    def test_mixed_sorted_and_deduped(self):
        assert parse_ports("80,20-22,22") == [20, 21, 22, 80]

    def test_whitespace_tolerant(self):
        assert parse_ports(" 22 , 80 ") == [22, 80]

    @pytest.mark.parametrize("spec", ["", "   ", ",,"])
    def test_empty_raises(self, spec):
        with pytest.raises(TargetError):
            parse_ports(spec)

    @pytest.mark.parametrize("spec", ["abc", "22,x", "80-"])
    def test_non_numeric_raises(self, spec):
        with pytest.raises(TargetError):
            parse_ports(spec)

    @pytest.mark.parametrize("spec", ["0", "65536", "70000", "0-10"])
    def test_out_of_range_raises(self, spec):
        with pytest.raises(TargetError):
            parse_ports(spec)

    def test_reversed_range_raises(self):
        with pytest.raises(TargetError):
            parse_ports("22-10")


class TestExpandTargets:
    def test_single_ip(self):
        assert expand_targets("10.0.0.5") == ["10.0.0.5"]

    def test_hostname_passthrough(self):
        assert expand_targets("example.com") == ["example.com"]

    def test_cidr_30_excludes_network_broadcast(self):
        assert expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]

    def test_cidr_31_includes_both(self):
        assert expand_targets("10.0.0.0/31") == ["10.0.0.0", "10.0.0.1"]

    def test_invalid_cidr_raises(self):
        with pytest.raises(TargetError):
            expand_targets("10.0.0.0/33")

    def test_oversized_cidr_raises(self):
        # /8 expands to ~16M addresses, well over the cap.
        with pytest.raises(TargetError):
            expand_targets("10.0.0.0/8")

    def test_empty_raises(self):
        with pytest.raises(TargetError):
            expand_targets("   ")

    def test_cap_constant_reasonable(self):
        assert MAX_EXPANDED_HOSTS >= 256


class TestIsAllowed:
    @pytest.mark.parametrize(
        "ip",
        ["127.0.0.1", "127.5.5.5", "10.0.0.1", "172.16.0.1", "172.31.255.255",
         "192.168.1.1", "::1"],
    )
    def test_allowed(self, ip):
        assert is_allowed(ip) is True

    @pytest.mark.parametrize(
        "ip",
        ["8.8.8.8", "1.1.1.1", "172.32.0.1", "192.169.0.1", "169.254.1.1",
         "203.0.113.5"],
    )
    def test_not_allowed(self, ip):
        assert is_allowed(ip) is False

    def test_garbage_not_allowed(self):
        assert is_allowed("not-an-ip") is False


class TestResolveHost:
    def test_ip_passthrough_no_dns(self, monkeypatch):
        # An IP literal must not trigger a DNS lookup.
        def boom(*a, **k):
            raise AssertionError("getaddrinfo should not be called for an IP")

        monkeypatch.setattr(socket, "getaddrinfo", boom)
        assert resolve_host("192.168.1.1") == "192.168.1.1"

    def test_hostname_uses_getaddrinfo(self, monkeypatch):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port: [(None, None, None, None, ("93.184.216.34", 0))],
        )
        assert resolve_host("example.com") == "93.184.216.34"
