"""MX fingerprint matching utilities.

The fingerprint data in ``disposable-mail-hosts.json`` describes dedicated
mail backends using exact MX hostnames, MX hostname suffixes, resolved IPv4
addresses, and IPv4 CIDR ranges. This module resolves MX evidence for a
candidate domain and matches it against those fingerprints conservatively.

Shared mail infrastructure (Cloudflare, Google, Microsoft) must never match
through IP evidence. Provider-specific hostnames on shared infrastructure -
for example ``<provider>.mail.protection.outlook.com`` - may still match as
explicit exact MX fingerprints because those hostnames are unique to one
provider configuration.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Tuple
from urllib.parse import quote

import dns.rdatatype

from ..constants import DISPOSABLE_MAIL_HOSTS_URL
from .dns import resolve_DNS_cached


SHARED_MX_INFRA_SUFFIXES = (
    "mx.cloudflare.net",
    "mail.protection.outlook.com",
    "protection.outlook.com",
    "google.com",
    "googlemail.com",
)

PROVIDER_SPECIFIC_SHARED_SUFFIXES = ("mail.protection.outlook.com",)


def fingerprint_source_url(provider: str) -> str:
    """Source-map attribution URL for one fingerprint provider."""
    return f"{DISPOSABLE_MAIL_HOSTS_URL}#{quote(provider, safe='')}"


@dataclass(frozen=True)
class MXEndpoint:
    """Resolved evidence for one MX hostname."""

    host: str
    addresses: frozenset[str]


@dataclass(frozen=True)
class MXFingerprint:
    """Compiled provider fingerprint."""

    provider: str
    mx_hosts: frozenset[str]
    mx_suffixes: frozenset[str]
    ip_addresses: frozenset[ipaddress.IPv4Address]
    ip_networks: tuple[ipaddress.IPv4Network, ...]
    ip_matching_enabled: bool


def normalize_hostname(host: str) -> str:
    """Normalize a DNS hostname for fingerprint comparison."""
    return host.strip().lower().rstrip(".")


def _host_in_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def is_shared_infra_host(host: str) -> bool:
    """Return True for shared multi-tenant MX infrastructure hostnames."""
    host = normalize_hostname(host)
    return any(_host_in_suffix(host, suffix) for suffix in SHARED_MX_INFRA_SUFFIXES)


def is_provider_specific_shared_host(host: str) -> bool:
    """Return True when a shared-infra hostname embeds a customer label."""
    host = normalize_hostname(host)
    return any(host.endswith("." + suffix) for suffix in PROVIDER_SPECIFIC_SHARED_SUFFIXES)


def exact_mx_match_allowed(host: str) -> bool:
    """Whether an exact MX-host fingerprint is safe for this hostname."""
    return not is_shared_infra_host(host) or is_provider_specific_shared_host(host)


def compile_mx_fingerprints(raw: dict[str, Any]) -> tuple[MXFingerprint, ...]:
    """Parse and validate raw ``disposable-mail-hosts.json`` content."""
    compiled = []
    for provider, entry in sorted((raw or {}).items()):
        if not isinstance(entry, dict):
            logging.warning("Ignoring invalid MX fingerprint entry for %s", provider)
            continue

        mx_hosts = frozenset(normalize_hostname(host) for host in entry.get("mx_hosts", []) if isinstance(host, str) and normalize_hostname(host))
        mx_suffixes = frozenset(normalize_hostname(host) for host in entry.get("mx_suffixes", []) if isinstance(host, str) and normalize_hostname(host))

        ip_addresses = set()
        for value in entry.get("ip_addresses", []):
            try:
                ip_addresses.add(ipaddress.IPv4Address(value))
            except (ipaddress.AddressValueError, TypeError, ValueError):
                logging.warning("Ignoring invalid IPv4 address for %s: %r", provider, value)

        ip_networks = []
        for value in entry.get("ip_ranges", []):
            try:
                network = ipaddress.IPv4Network(value)
                ip_networks.append(network)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, TypeError, ValueError):
                logging.warning("Ignoring invalid IPv4 range for %s: %r", provider, value)

        # IP evidence is only safe for dedicated infrastructure. If a provider
        # fingerprint contains a shared-infra MX host, its stored addresses may
        # belong to the shared platform rather than to the disposable operator.
        ip_matching_enabled = not any(is_shared_infra_host(host) for host in mx_hosts)

        compiled.append(
            MXFingerprint(
                provider=provider,
                mx_hosts=mx_hosts,
                mx_suffixes=mx_suffixes,
                ip_addresses=frozenset(ip_addresses),
                ip_networks=tuple(ip_networks),
                ip_matching_enabled=ip_matching_enabled,
            )
        )
    return tuple(compiled)


def _suffix_mx_match(host: str, fingerprint: MXFingerprint) -> bool:
    for suffix in fingerprint.mx_suffixes:
        # A shared-infra suffix would overmatch unrelated tenants and is never
        # valid as provider evidence.
        if is_shared_infra_host(suffix):
            continue
        if _host_in_suffix(host, suffix):
            return True
    return False


def _ip_matches(ip: ipaddress.IPv4Address, fingerprint: MXFingerprint) -> bool:
    if not fingerprint.ip_matching_enabled:
        return False
    return ip in fingerprint.ip_addresses or any(ip in network for network in fingerprint.ip_networks)


def match_mx_fingerprints(endpoints: Iterable[MXEndpoint], fingerprints: Iterable[MXFingerprint]) -> set[str]:
    """Return provider names matching the resolved MX evidence."""
    matches = set()
    fingerprint_list = list(fingerprints)
    for endpoint in endpoints:
        host = normalize_hostname(endpoint.host)
        if not host:
            continue

        addresses = set()
        for value in endpoint.addresses:
            try:
                addresses.add(ipaddress.IPv4Address(value))
            except (ipaddress.AddressValueError, TypeError, ValueError):
                continue

        for fingerprint in fingerprint_list:
            if host in fingerprint.mx_hosts and exact_mx_match_allowed(host):
                matches.add(fingerprint.provider)
                continue
            if _suffix_mx_match(host, fingerprint):
                matches.add(fingerprint.provider)
                continue
            if not is_shared_infra_host(host) and any(_ip_matches(address, fingerprint) for address in addresses):
                matches.add(fingerprint.provider)
    return matches


def _resolve_a_addresses(host: str, cache_key: Any) -> list[str]:
    """Collect the IPv4 addresses of a host, empty list on any failure."""
    address_response = resolve_DNS_cached(host, dns.rdatatype.A, cache_key)
    if isinstance(address_response, str) or not address_response:
        return []
    return [record.address for record in address_response if getattr(record, "address", None)]


def fetch_mx_endpoints(
    domain: str,
    nameservers: Optional[list[str]] = None,
    dnsport: Optional[int] = None,
    resolver_timeout: Optional[int] = None,
) -> Tuple[str, tuple[MXEndpoint, ...]]:
    """Resolve MX hostnames and their IPv4 addresses for a domain.

    Mail routing does not require explicit MX records: with no MX defined,
    the domain itself becomes the implicit mail endpoint and receives mail
    at its A record addresses (RFC 5321 sec. 5.1). The fallback applies only
    to definitive "no MX defined" answers - transient resolution failures
    leave routing unknown and yield no endpoints. Null-MX domains (RFC 7505)
    explicitly accept no mail and never fall back. The wildcard-MX probe of
    ``fetch_MX`` intentionally stays unused: fingerprint attribution should
    describe the actual records of the exact candidate domain.
    """
    if resolver_timeout is None:
        resolver_timeout = 20
    cache_key = (tuple(nameservers) if nameservers else None, dnsport, resolver_timeout)
    response = resolve_DNS_cached(domain, dns.rdatatype.MX, cache_key)

    if isinstance(response, str):
        if response not in ("no answer section", "resolved but no entry"):
            return domain, ()
    elif response and response.rrset:
        endpoints = []
        for record in response.rrset:
            host = normalize_hostname(record.exchange.to_text())
            if host in {"", ".", "localhost"}:
                continue
            endpoints.append(MXEndpoint(host, frozenset(_resolve_a_addresses(host, cache_key))))
        return domain, tuple(sorted(endpoints, key=lambda endpoint: endpoint.host))
    else:
        return domain, ()

    # Implicit MX: the domain itself is the mail endpoint (RFC 5321 sec. 5.1)
    addresses = _resolve_a_addresses(domain, cache_key)
    if not addresses:
        return domain, ()
    return domain, (MXEndpoint(normalize_hostname(domain), frozenset(addresses)),)
