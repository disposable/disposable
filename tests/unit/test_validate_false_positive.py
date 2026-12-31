"""Tests for false-positive issue validation."""

import importlib.util
import io
import sys
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parents[2] / "tools" / "validate_false_positive.py"
spec = importlib.util.spec_from_file_location("validate_false_positive", MODULE_PATH)
validator = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = validator
spec.loader.exec_module(validator)

DomainResult = validator.DomainResult
build_comment = validator.build_comment
parse_domains = validator.parse_domains
validate = validator.validate


def issue_body(domain_field: str) -> str:
    return (
        "### Pre-submission checklist\n\n"
        "- [x] I have used the lookup tool\n\n"
        f"### Domain name\n\n{domain_field}\n\n"
        "### Source list\n\nhttps://throwaway.cloud/list.txt\n\n"
        "### Additional information\n\nTest report.\n"
    )


class TestParseDomains:
    def test_comma_separated_domains(self):
        assert parse_domains("spkron.com, tomvle.com, jerrsha.com") == [
            "spkron.com",
            "tomvle.com",
            "jerrsha.com",
        ]

    def test_normalizes_and_deduplicates_domains(self):
        assert parse_domains("`SPKRON.COM`; tomvle.com.\nspkron.com not-a-domain") == [
            "spkron.com",
            "tomvle.com",
        ]


class TestValidateFalsePositive:
    def test_fetch_domain_sources(self):
        data = b"https://source-a/list.txt:spkron.com\nhttps://source-b/list.txt:tomvle.com\nhttps://source-a/list.txt:spkron.com\n"
        with patch.object(validator, "urlopen", return_value=io.BytesIO(data)):
            assert validator.fetch_domain_sources("map-url", ["spkron.com", "tomvle.com"]) == {
                "spkron.com": ["https://source-a/list.txt"],
                "tomvle.com": ["https://source-b/list.txt"],
            }

    def test_validate_multiple_domains(self):
        body = issue_body("spkron.com, tomvle.com, jerrsha.com")
        with (
            patch.object(validator, "fetch_lines", return_value={"spkron.com", "tomvle.com"}),
            patch.object(
                validator,
                "fetch_domain_sources",
                return_value={
                    "spkron.com": ["https://throwaway.cloud/list.txt"],
                    "tomvle.com": ["https://throwaway.cloud/list.txt"],
                },
            ) as fetch_sources,
            patch.object(validator, "get_managed_sources", return_value=set()),
        ):
            results, claimed_source = validate("domains-url", "map-url", "generator.py", body)

        assert [result.domain for result in results] == ["spkron.com", "tomvle.com", "jerrsha.com"]
        assert [result.found for result in results] == [True, True, False]
        assert results[0].actual_sources == ("https://throwaway.cloud/list.txt",)
        assert results[2].actual_sources == ()
        assert not any(result.has_managed_source for result in results)
        assert claimed_source == "https://throwaway.cloud/list.txt"
        fetch_sources.assert_called_once_with("map-url", ["spkron.com", "tomvle.com"])

    def test_validate_marks_managed_sources(self):
        body = issue_body("managed.example")
        with (
            patch.object(validator, "fetch_lines", return_value={"managed.example"}),
            patch.object(validator, "fetch_domain_sources", return_value={"managed.example": ["managed-source"]}),
            patch.object(validator, "get_managed_sources", return_value={"managed-source"}),
        ):
            results, _ = validate("domains-url", "map-url", "generator.py", body)

        assert results == [
            DomainResult(
                domain="managed.example",
                found=True,
                actual_sources=("managed-source",),
                has_managed_source=True,
            )
        ]

    def test_external_comment_reports_each_domain(self):
        results = [
            DomainResult("spkron.com", True, ("https://throwaway.cloud/list.txt",), False),
            DomainResult("jerrsha.com", False, (), False),
        ]

        comment = build_comment(results, "https://throwaway.cloud/list.txt")

        assert "- `spkron.com`: external source(s): [https://throwaway.cloud/list.txt](https://throwaway.cloud/list.txt)" in comment
        assert "- `jerrsha.com`: not currently listed" in comment
        assert "Domain result(s):" in comment

    def test_unlisted_comment_reports_each_domain(self):
        results = [
            DomainResult("spkron.com", False, (), False),
            DomainResult("tomvle.com", False, (), False),
        ]

        comment = build_comment(results, "https://throwaway.cloud/list.txt")

        assert "**spkron.com**, **tomvle.com**" in comment
        assert "do not appear to be currently listed" in comment
