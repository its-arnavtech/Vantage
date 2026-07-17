"""Tests for version comparison and CVE matching — core coverage focus."""

from __future__ import annotations

import json

import pytest

from vantage.cve import (
    LocalJSONSource,
    match_cves,
    satisfies,
    version_key,
)
from vantage.models import ServiceInfo, Severity


class TestVersionKey:
    @pytest.mark.parametrize(
        "a,b",
        [
            ("1.0.0", "1.0.1"),
            ("2.4.25", "2.4.49"),
            ("8.2", "8.2p1"),      # patch release is greater
            ("9.7p1", "9.8"),      # numeric bump beats patch level
            ("1.0a", "1.0.1"),     # alpha run ranks below a numeric run
            ("10.3.9", "10.3.24"),  # numeric, not lexical, comparison
        ],
    )
    def test_ordering(self, a, b):
        assert version_key(a) < version_key(b)
        assert version_key(b) > version_key(a)

    def test_equal(self):
        assert version_key("2.3.4") == version_key("2.3.4")


class TestSatisfies:
    def test_exact_match(self):
        assert satisfies("2.3.4", {"==": "2.3.4"}) is True
        assert satisfies("2.3.5", {"==": "2.3.4"}) is False

    def test_less_than_exclusive(self):
        assert satisfies("2.3.3", {"<": "2.3.4"}) is True
        assert satisfies("2.3.4", {"<": "2.3.4"}) is False

    def test_less_than_or_equal_inclusive(self):
        assert satisfies("2.3.4", {"<=": "2.3.4"}) is True
        assert satisfies("2.3.5", {"<=": "2.3.4"}) is False

    def test_greater_equal_inclusive(self):
        assert satisfies("2.3.4", {">=": "2.3.4"}) is True
        assert satisfies("2.3.3", {">=": "2.3.4"}) is False

    def test_range_and_semantics(self):
        c = {">=": "2.0.0", "<": "3.0.0"}
        assert satisfies("2.5.0", c) is True
        assert satisfies("3.0.0", c) is False
        assert satisfies("1.9.9", c) is False

    def test_patch_letter_boundaries(self):
        assert satisfies("8.2p1", {">=": "8.2"}) is True
        assert satisfies("8.2p1", {"<": "8.2p1"}) is False
        assert satisfies("8.2p1", {"<": "8.3"}) is True

    def test_empty_constraints_true(self):
        assert satisfies("anything.1.2", {}) is True

    def test_unknown_operator_raises(self):
        with pytest.raises(ValueError):
            satisfies("1.0.0", {"~=": "1.0.0"})


@pytest.fixture
def bundled_source() -> LocalJSONSource:
    return LocalJSONSource()


class TestMatchAgainstBundledDB:
    def test_vsftpd_backdoor_matches(self, bundled_source):
        svc = ServiceInfo(product="vsftpd", version="2.3.4")
        matches = match_cves(svc, bundled_source)
        ids = [m.cve_id for m in matches]
        assert "CVE-2011-2523" in ids
        assert matches[0].severity is Severity.CRITICAL

    def test_vsftpd_patched_no_match(self, bundled_source):
        svc = ServiceInfo(product="vsftpd", version="3.0.3")
        assert match_cves(svc, bundled_source) == []

    def test_openssh_multiple_matches_sorted(self, bundled_source):
        svc = ServiceInfo(product="OpenSSH", version="8.2p1")
        matches = match_cves(svc, bundled_source)
        assert len(matches) >= 2
        # sorted most-severe first
        ranks = [m.severity.rank for m in matches]
        assert ranks == sorted(ranks, reverse=True)
        assert matches[0].severity is Severity.CRITICAL

    def test_case_insensitive_product(self, bundled_source):
        svc = ServiceInfo(product="OPENSSH", version="8.2p1")
        assert len(match_cves(svc, bundled_source)) >= 1

    def test_unknown_product_no_match(self, bundled_source):
        svc = ServiceInfo(product="TotallyFakeServer", version="1.0.0")
        assert match_cves(svc, bundled_source) == []

    def test_no_service_no_match(self, bundled_source):
        assert match_cves(None, bundled_source) == []

    def test_version_spec_is_populated(self, bundled_source):
        svc = ServiceInfo(product="vsftpd", version="2.3.4")
        match = match_cves(svc, bundled_source)[0]
        assert match.version_spec  # human-readable constraint summary


class TestMatchWithCustomSource:
    def test_empty_constraints_match_without_version(self, tmp_path):
        db = tmp_path / "db.json"
        db.write_text(
            json.dumps(
                [
                    {
                        "cve_id": "CVE-9999-0001",
                        "product": "Widget",
                        "severity": "high",
                        "cvss": 7.5,
                        "description": "affects all versions",
                        "constraints": {},
                    }
                ]
            ),
            encoding="utf-8",
        )
        source = LocalJSONSource(db)
        # Product known but version unknown -> still matches an all-versions CVE.
        svc = ServiceInfo(product="Widget", version=None)
        matches = match_cves(svc, source)
        assert [m.cve_id for m in matches] == ["CVE-9999-0001"]

    def test_versioned_cve_skipped_when_version_unknown(self, tmp_path):
        db = tmp_path / "db.json"
        db.write_text(
            json.dumps(
                [
                    {
                        "cve_id": "CVE-9999-0002",
                        "product": "Widget",
                        "severity": "high",
                        "cvss": 7.5,
                        "description": "needs a version",
                        "constraints": {"<": "2.0.0"},
                    }
                ]
            ),
            encoding="utf-8",
        )
        source = LocalJSONSource(db)
        svc = ServiceInfo(product="Widget", version=None)
        assert match_cves(svc, source) == []


class TestBundledDataset:
    def test_dataset_size(self, bundled_source):
        assert len(bundled_source) >= 30

    def test_all_severities_valid(self, bundled_source):
        # Every signature parsed into a valid Severity enum.
        for sigs in bundled_source._by_product.values():
            for sig in sigs:
                assert isinstance(sig.severity, Severity)
