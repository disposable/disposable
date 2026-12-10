"""Tests for MX fingerprint attribution and retention."""

import json
from unittest.mock import patch

from disposablehosts.constants import DISPOSABLE_MAIL_HOSTS_URL
from disposablehosts.generator import disposableHostGenerator
from disposablehosts.history import DomainHistory
from disposablehosts.utils.mx_fingerprint import (
    MXEndpoint,
    compile_mx_fingerprints,
    fingerprint_source_url,
    match_mx_fingerprints,
)


def _fingerprints(tmp_path, data):
    path = tmp_path / "fingerprints.json"
    path.write_text(json.dumps(data))
    return str(path)


def _match(host, addresses=()):
    return (MXEndpoint(host, frozenset(addresses)),)


class TestMXFingerprintMatching:
    """Matcher semantics for exact hosts, suffixes, IPs and shared infrastructure."""

    def test_exact_mx_host_matches(self):
        fingerprints = compile_mx_fingerprints({"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        assert match_mx_fingerprints(_match("mail.jabmag.com"), fingerprints) == {"jabmag.com"}
        assert match_mx_fingerprints(_match("other.example.com"), fingerprints) == set()

    def test_mx_suffix_matches_wildcard_hosts(self):
        fingerprints = compile_mx_fingerprints({"erinn.biz": {"mx_suffixes": ["erinn.biz"]}})
        assert match_mx_fingerprints(_match("recv-1.erinn.biz"), fingerprints) == {"erinn.biz"}
        assert match_mx_fingerprints(_match("erinn.biz"), fingerprints) == {"erinn.biz"}
        assert match_mx_fingerprints(_match("erinn.biz.evil.example.com"), fingerprints) == set()

    def test_ip_address_and_cidr_match(self):
        fingerprints = compile_mx_fingerprints({
            "firstmail.ltd": {"ip_ranges": ["195.123.189.240/29"]},
            "mailbin.cyou": {"ip_addresses": ["148.113.1.59"]},
        })
        assert match_mx_fingerprints(_match("mail.example.com", ["195.123.189.244"]), fingerprints) == {"firstmail.ltd"}
        assert match_mx_fingerprints(_match("mail.example.com", ["148.113.1.59"]), fingerprints) == {"mailbin.cyou"}
        assert match_mx_fingerprints(_match("mail.example.com", ["148.113.1.60"]), fingerprints) == set()

    def test_generic_shared_mx_never_matches_exact_or_ip(self):
        fingerprints = compile_mx_fingerprints({"bad.example": {"mx_hosts": ["route1.mx.cloudflare.net"], "ip_addresses": ["198.51.100.10"]}})
        endpoints = _match("route1.mx.cloudflare.net", ["198.51.100.10"])
        assert match_mx_fingerprints(endpoints, fingerprints) == set()

    def test_shared_mx_ip_never_matches_ip_only_fingerprint(self):
        fingerprints = compile_mx_fingerprints({"dedicated.example": {"ip_addresses": ["198.51.100.10"]}})
        endpoints = _match("route1.mx.cloudflare.net", ["198.51.100.10"])
        assert match_mx_fingerprints(endpoints, fingerprints) == set()

    def test_hostname_matching_normalizes_case_and_trailing_dots(self):
        fingerprints = compile_mx_fingerprints({"jabmag.com": {"mx_hosts": ["MAIL.JabMag.com."]}})
        assert match_mx_fingerprints(_match("mail.jabmag.COM."), fingerprints) == {"jabmag.com"}

    def test_provider_specific_shared_mx_matches_but_ip_does_not(self):
        fingerprints = compile_mx_fingerprints({
            "tempgbox.net": {
                "mx_hosts": ["tempgbox-net.mail.protection.outlook.com"],
                "ip_addresses": ["52.101.144.3"],
            }
        })
        exact = _match("tempgbox-net.mail.protection.outlook.com", ["52.101.144.3"])
        assert match_mx_fingerprints(exact, fingerprints) == {"tempgbox.net"}

        other_customer_same_ip = _match("other-customer.mail.protection.outlook.com", ["52.101.144.3"])
        assert match_mx_fingerprints(other_customer_same_ip, fingerprints) == set()


class TestGeneratorMXFingerprinting:
    """Generator integration for attribution and retention."""

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_matched_domains_are_attributed_in_source_map(self, mock_fetch, tmp_path):
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        gen = disposableHostGenerator(
            {"dns_verify": True, "mx_fingerprint_file": fp_file},
            out_file=str(tmp_path / "domains"),
        )
        gen.domains = {"member-example.com", "other-example.com"}

        def fake_fetch(domain, *_args):
            if domain == "member-example.com":
                return domain, _match("mail.jabmag.com")
            return domain, ()

        mock_fetch.side_effect = fake_fetch
        gen._apply_mx_fingerprinting()

        assert gen.mx_fingerprint_matches == {"member-example.com": {"jabmag.com"}}
        assert gen.source_map[fingerprint_source_url("jabmag.com")] == {"member-example.com"}
        assert gen.domain_seen[DISPOSABLE_MAIL_HOSTS_URL] == {"member-example.com"}

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_retention_injects_previously_matched_domain(self, mock_fetch, tmp_path):
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        options = {"dns_verify": True, "mx_fingerprint_file": fp_file}
        out_file = str(tmp_path / "domains")

        first = disposableHostGenerator(options, out_file=out_file)
        first.domains = {"member-example.com"}
        mock_fetch.return_value = ("member-example.com", _match("mail.jabmag.com"))
        first._apply_mx_fingerprinting()

        second = disposableHostGenerator(options, out_file=out_file)
        second.domains = set()
        second.sources = []
        second._apply_retention()

        assert second.domains == {"member-example.com"}

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_whitelisted_domains_are_not_attributed(self, mock_fetch, tmp_path):
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        gen = disposableHostGenerator(
            {"dns_verify": True, "mx_fingerprint_file": fp_file},
            out_file=str(tmp_path / "domains"),
        )
        gen.domains = {"member-example.com"}
        gen.skip = {"member-example.com"}
        gen._apply_whitelist()
        gen._apply_mx_fingerprinting()

        assert gen.mx_fingerprint_matches == {}
        assert fingerprint_source_url("jabmag.com") not in gen.source_map
        mock_fetch.assert_not_called()

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_partial_source_runs_do_not_update_fingerprint_history(self, mock_fetch, tmp_path):
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        gen = disposableHostGenerator(
            {"dns_verify": True, "mx_fingerprint_file": fp_file, "src_filter": "OnlyOneSource"},
            out_file=str(tmp_path / "domains"),
        )
        gen.domains = {"member-example.com"}
        gen._apply_mx_fingerprinting()
        mock_fetch.assert_not_called()
        assert gen.mx_fingerprint_matches == {}

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_skip_src_run_still_fingerprints(self, mock_fetch, tmp_path):
        """--skip-src shapes production runs permanently and must not block scanning."""
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        gen = disposableHostGenerator(
            {"mx_fingerprinting": True, "mx_fingerprint_file": fp_file, "skip_src": ["Tempmailo"]},
            out_file=str(tmp_path / "domains"),
        )
        gen.domains = {"member-example.com"}
        mock_fetch.return_value = ("member-example.com", _match("mail.jabmag.com"))
        gen._apply_mx_fingerprinting()
        assert gen.mx_fingerprint_matches == {"member-example.com": {"jabmag.com"}}

    @patch("disposablehosts.generator.fetch_mx_endpoints")
    def test_skip_scrape_run_still_fingerprints(self, mock_fetch, tmp_path):
        """--skip-scrape shapes production runs permanently and must not block scanning."""
        fp_file = _fingerprints(tmp_path, {"jabmag.com": {"mx_hosts": ["mail.jabmag.com"]}})
        gen = disposableHostGenerator(
            {"mx_fingerprinting": True, "mx_fingerprint_file": fp_file, "skip_scrape": True},
            out_file=str(tmp_path / "domains"),
        )
        gen.domains = {"member-example.com"}
        mock_fetch.return_value = ("member-example.com", _match("mail.jabmag.com"))
        gen._apply_mx_fingerprinting()
        assert gen.mx_fingerprint_matches == {"member-example.com": {"jabmag.com"}}


class TestDomainHistoryEmptyReconcile:
    """A successfully reconciled empty source retires its previous rows."""

    def test_empty_source_result_retires_previous_rows(self, tmp_path):
        with DomainHistory(tmp_path / "history.duckdb", 30) as history:
            history.reconcile({"Src": {"member-example.com"}})
            history.reconcile({"Src": set()})
            row = history._conn.execute("SELECT retired_at FROM domain_history WHERE source = 'Src' AND domain = 'member-example.com'").fetchone()
        assert row is not None
        assert row[0] is not None
