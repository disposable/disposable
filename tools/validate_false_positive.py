#!/usr/bin/env python3
"""Validate a false-positive issue and post an automated response."""

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from urllib.request import urlopen


def parse_section(body: str, heading: str) -> str:
    """Extract the value of a markdown section by its heading."""
    pattern = re.compile(
        rf"^### {re.escape(heading)}\s*\n\s*(.+?)(?=\n### |\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(body)
    if match:
        return match.group(1).strip()
    return ""


DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DomainResult:
    domain: str
    found: bool
    actual_sources: tuple[str, ...]
    has_managed_source: bool


def parse_domains(value: str) -> list[str]:
    """Parse one or more domains from the issue's domain field."""
    domains = []
    for candidate in re.split(r"[,;\s]+", value):
        domain = candidate.strip().strip("`*_<>[](){}").rstrip(".").lower()
        if domain and DOMAIN_PATTERN.fullmatch(domain) and domain not in domains:
            domains.append(domain)
    return domains


def get_managed_sources(generator_path: str) -> set:
    """Parse generator.py and return URLs of sources managed by this repository."""
    managed = set()
    with open(generator_path, "r") as f:
        content = f.read()
    for block in re.finditer(r"\{[^{}]*?\}", content):
        block_text = block.group()
        if '"src"' not in block_text and "'src'" not in block_text:
            continue
        if '"external": False' not in block_text and "'external': False" not in block_text:
            continue
        src_match = re.search(r'["\']src["\']:\s*["\']([^"\']+)["\']', block_text)
        if src_match:
            managed.add(src_match.group(1))
    return managed


def fetch_lines(url: str) -> set[str]:
    """Fetch a text file from a URL and return its lines as a set."""
    with urlopen(url) as response:
        return {line.decode("utf-8").strip() for line in response}


def format_source(url: str) -> str:
    """Format a source URL as markdown with an optional GitHub issue link."""
    if url.startswith("https://raw.githubusercontent.com/"):
        parts = url.split("/")
        user, repo, branch = parts[3], parts[4], parts[5]
        file_path = "/".join(parts[6:])
        blob_url = f"https://github.com/{user}/{repo}/blob/{branch}/{file_path}"
        issue_url = f"https://github.com/{user}/{repo}/issues/new"
        return f"[{user}/{repo}/{file_path}]({blob_url}) ([report false positive to source]({issue_url}))"
    return f"[{url}]({url})"


def fetch_domain_sources(url: str, domains: list[str]) -> dict[str, list[str]]:
    """Fetch source mappings for the requested domains."""
    wanted = set(domains)
    sources = {domain: [] for domain in domains}
    if not wanted:
        return sources

    with urlopen(url) as response:
        for line in response:
            line = line.decode("utf-8").strip()
            src, separator, domain = line.rpartition(":")
            if separator and domain in wanted and src not in sources[domain]:
                sources[domain].append(src)
    return sources


def validate(
    domains_url: str,
    source_map_url: str,
    generator_path: str,
    issue_body: str,
) -> tuple[list[DomainResult], str]:
    """
    Validate a false-positive report.

    Returns:
        domain_results: validation results for each parsed domain
        claimed_source: the parsed claimed source URL
    """
    domains = parse_domains(parse_section(issue_body, "Domain name"))
    claimed_source = parse_section(issue_body, "Source list")

    blocklisted_domains = fetch_lines(domains_url)
    listed_domains = [domain for domain in domains if domain in blocklisted_domains]
    source_map = fetch_domain_sources(source_map_url, listed_domains)
    managed_sources = get_managed_sources(generator_path)

    results = []
    for domain in domains:
        actual_sources = source_map.get(domain, [])
        results.append(
            DomainResult(
                domain=domain,
                found=domain in blocklisted_domains,
                actual_sources=tuple(actual_sources),
                has_managed_source=any(src in managed_sources for src in actual_sources),
            )
        )

    return results, claimed_source


def format_domain_result(result: DomainResult) -> str:
    """Format one domain's validation result."""
    if not result.found:
        return f"- `{result.domain}`: not currently listed"

    source_kind = "managed" if result.has_managed_source else "external"
    sources = ", ".join(format_source(src) for src in result.actual_sources) or "_No sources found._"
    return f"- `{result.domain}`: {source_kind} source(s): {sources}"


def build_comment(results: list[DomainResult], claimed_source: str) -> str:
    """Build the appropriate comment based on validation results."""
    domains_text = ", ".join(f"**{result.domain}**" for result in results)
    domain_found = any(result.found for result in results)

    if not domain_found:
        return (
            f"Thank you for your message!\n\n"
            f"To confirm the status of your domain, please use the following lookup link:\n"
            f"https://disposable.github.io/disposable-email-domains/lookup\n\n"
            f"Your domain(s) {domains_text} do not appear to be currently listed in our blocklist.\n\n"
            f"This issue will remain closed. Please reply to this ticket if you need it reopened."
        )

    results_block = "\n".join(format_domain_result(result) for result in results)
    has_managed_source = any(result.has_managed_source for result in results if result.found)

    if not has_managed_source:
        return (
            f"Thank you for your message!\n\n"
            f"To confirm the status of your domain, please use the following lookup link:\n"
            f"https://disposable.github.io/disposable-email-domains/lookup\n\n"
            f"Domain result(s):\n\n"
            f"{results_block}\n\n"
            f"Listed domains are sourced externally. We are an aggregator and do **not** manage these sources. "
            f"To have a domain removed, you must report the false positive to each source directly. "
            f"Domains marked as not currently listed need no action.\n\n"
            f"Once the source(s) remove a domain, it will automatically disappear from our list at the next update.\n\n"
            f"If the listing is actively hurting you (e.g. mail delivery being rejected), we can add the domain "
            f"to our whitelist temporarily while upstream removal is pending - entries carry an expiry date, "
            f"so it is a bridge, not a permanent fix. Reply to this issue if you want that.\n\n"
            f"This issue will remain closed. Please reply if you need it reopened after the source(s) have been updated."
        )

    return (
        f"✅ Validation passed\n\n"
        f"- **Domain(s)**: {domains_text}\n"
        f"- **Claimed source**: {claimed_source or '(not provided)'}\n"
        f"- **Result(s)**:\n\n"
        f"{results_block}\n\n"
        f"At least one domain is listed from a source managed by this repository. "
        f"A maintainer will review this request."
    )


def post_comment(issue_number: str, comment: str) -> None:
    """Post a comment on the issue using the GitHub CLI."""
    subprocess.run(
        ["gh", "issue", "comment", issue_number, "--body", comment],
        check=True,
    )


def close_issue(issue_number: str, comment: str) -> None:
    """Close the issue with a final comment using the GitHub CLI."""
    subprocess.run(
        ["gh", "issue", "close", issue_number, "--reason", "not planned", "--comment", comment],
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate a false-positive issue and post an automated response.",
    )
    parser.add_argument("--issue-number", required=True, help="GitHub issue number")
    parser.add_argument("--issue-body", required=True, help="GitHub issue body text")
    parser.add_argument(
        "--domains-url",
        default="https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains.txt",
        help="URL to domains.txt",
    )
    parser.add_argument(
        "--source-map-url",
        default="https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains_source_map.txt",
        help="URL to domains_source_map.txt",
    )
    parser.add_argument("--generator-file", default="src/disposablehosts/generator.py", help="Path to generator.py")

    args = parser.parse_args()

    results, claimed_source = validate(
        args.domains_url,
        args.source_map_url,
        args.generator_file,
        args.issue_body,
    )

    if not results:
        print("Could not parse domain from issue body; skipping validation.")
        sys.exit(0)

    comment = build_comment(results, claimed_source)
    if any(result.found and result.has_managed_source for result in results):
        post_comment(args.issue_number, comment)
    else:
        close_issue(args.issue_number, comment)


if __name__ == "__main__":
    main()
