"""Main disposable email domain generator class."""

import base64
import concurrent.futures
import datetime
import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union, cast
from urllib.parse import urlparse

import httpx
import tldextract
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from websocket import create_connection

from .constants import (
    DISPOSABLE_GREYLIST_URL,
    DISPOSABLE_MAIL_HOSTS_URL,
    DISPOSABLE_WHITELIST_URL,
    DOMAIN_RE,
    DOMAIN_SEARCH_RE,
    MAILSERVICES_URL,
    generate_random_string,
)
from .history import DomainHistory
from .remote_data import remoteData
from .sources.file import fetch_file_source
from .sources.http import fetch_http_source
from .sources.websocket import fetch_websocket_source
from .utils.dns import fetch_MX
from .utils.mx_fingerprint import MXFingerprint, compile_mx_fingerprints, fetch_mx_endpoints, fingerprint_source_url, match_mx_fingerprints


class DeltaCheckError(RuntimeError):
    """Raised when a run would remove too many domains (likely source outage)."""


class disposableHostGenerator:
    """Generator for collecting and validating disposable email domains."""

    sources: List[Dict[str, Any]] = [  # noqa: RUF012 - Mutable default is intentional, copied in __init__
        {"type": "list", "external": True, "src": "https://gist.githubusercontent.com/adamloving/4401361/raw/"},
        {"type": "list", "external": False, "src": "https://raw.githubusercontent.com/disposable/static-disposable-lists/master/mail-data-hosts-net.txt"},
        {"type": "list", "external": True, "src": "https://raw.githubusercontent.com/wesbos/burner-email-providers/master/emails.txt"},
        {"type": "list", "external": False, "src": "https://raw.githubusercontent.com/disposable/static-disposable-lists/master/manual.txt"},
        {
            "type": "list",
            "external": True,
            "src": "https://raw.githubusercontent.com/martenson/disposable-email-domains/master/disposable_email_blocklist.conf",
        },
        {"type": "list", "external": True, "src": "https://raw.githubusercontent.com/daisy1754/jp-disposable-emails/master/list.txt"},
        {"type": "list", "external": True, "src": "https://raw.githubusercontent.com/FGRibreau/mailchecker/master/list.txt"},
        {"type": "list", "external": True, "src": "https://raw.githubusercontent.com/7c/fakefilter/main/txt/data.txt"},
        # https://github.com/flotwig/disposable-email-addresses/ - no longer updated
        # {"type": "list", "external": True, "src": "https://raw.githubusercontent.com/flotwig/disposable-email-addresses/master/domains.txt"},
        {"type": "sha1", "external": True, "src": "https://raw.githubusercontent.com/GeroldSetz/Mailinator-Domains/master/mailinator_domains_from_bdea.cc.txt"},
        {
            "type": "list",
            "external": True,
            "src": "https://raw.githubusercontent.com/GeroldSetz/emailondeck.com-domains/refs/heads/master/emailondeck.com_domains_from_bdea.cc.txt",
        },
        {"type": "list", "external": True, "src": "https://throwaway.cloud/list.txt"},
        {
            "type": "list",
            "external": True,
            "src": "https://raw.githubusercontent.com/castle/disposable-email-domains/master/disposable-email-domains.txt",
        },
        {
            "type": "list",
            "external": True,
            "src": "https://raw.githubusercontent.com/jespernissen/disposable-maildomain-list/master/disposable-maildomain-list.txt",
        },
        {
            "type": "list",
            "external": True,
            "src": "https://raw.githubusercontent.com/unkn0w/disposable-email-domain-list/main/domains.txt",
        },
        {"type": "json", "src": "https://inboxes.com/api/v2/domain", "retain": True},
        {"type": "json", "src": "https://api.internal.temp-mail.io/api/v2/domains", "retain": True},
        {"type": "json", "src": "https://mailforspams.com/api/v1/domains", "retain": True},
        # fakemail.net - working again (HTTP 200)
        {"type": "html", "src": "https://www.fakemail.net/index/index", "regex": DOMAIN_SEARCH_RE, "retain": True},
        # mailpoof.com - DNS NXDOMAIN, service permanently offline
        # {"type": "json", "src": "https://api.mailpoof.com/domains"},
        # dropmail.me - WebSocket URL changed to /api/graphql/<token>/websocket, needs new implementation
        # {"type": "ws", "src": "wss://dropmail.me/websocket"},
        # tempmail.ninja - Nuxt SPA backed by a Socket.IO service (no domains in markup)
        {"type": "custom", "src": "TempmailNinja", "scrape": True, "retain": True},
        # tmp.al - luxusmail.org redirects here (HTTP 301), now an Android app
        # TODO: Investigate Android app - may need new extraction method
        # {"type": "html", "src": "https://tmp.al",
        #     "regex": re.compile(r"""<a.+?domain-selector\"[^>]+>@([a-z0-9\.-]{1,128})""", re.I)},
        # tempmailo.com - interactive Turnstile challenge, flaresolverr cannot solve
        # {"type": "custom", "src": "Tempmailo", "scrape": True},
        {"type": "custom", "src": "Tempamail", "retain": True},
        {"type": "custom", "src": "YYDSMail", "retain": True},
        {"type": "custom", "src": "TenMinutesEmail", "scrape": True, "retain": True},
        {"type": "custom", "src": "TempmailPro", "retain": True},
        {"type": "custom", "src": "TestinatorEmail", "retain": True},
        {"type": "custom", "src": "TempFwd", "retain": True},
        {"type": "custom", "src": "Emailnator", "scrape": True, "retain": True},
        {"type": "custom", "src": "TmpAl", "retain": True},
        {"type": "custom", "src": "Boomlify", "retain": True},
        {"type": "custom", "src": "TempmailFish", "retain": True},
        {"type": "custom", "src": "GPTMail", "retain": True},
        {"type": "custom", "src": "FiveMinMail", "scrape": True, "retain": True},
        {"type": "custom", "src": "Mailper", "retain": True},
        {"type": "custom", "src": "FakemailApp", "retain": True},
        {"type": "custom", "src": "KukuLu", "retain": True},
        {"type": "custom", "src": "OnetimeMail", "scrape": True, "retain": True},
        {"type": "custom", "src": "FifteenQM", "scrape": True, "retain": True},
        {"type": "custom", "src": "AdGuardTempMail", "scrape": True, "retain": True},
        # tmailor.com - cloudflare challenge, API returns HTTP 403
        # {"type": "custom", "src": "Tmailor", "scrape": True},
        # correotemporal.org - redirects to tempmail.ninja (HTTP 301)
        # {"type": "html", "src": "https://correotemporal.org", "regex": DOMAIN_SEARCH_RE},
        {"type": "file", "src": "blacklist.txt", "ignore_not_exists": True},
        {"type": "custom", "src": "Emailfake", "scrape": True, "retain": True},
        {"type": "custom", "src": "EmailFake", "scrape": True, "retain": True},
        {"type": "custom", "src": "Tempm", "scrape": True, "retain": True},
        {"type": "custom", "src": "MailFake", "scrape": True, "retain": True},
        {"type": "custom", "src": "GeneratorEmail", "scrape": True, "retain": True},
        {"type": "html", "src": "https://www.guerrillamail.com/en/", "retain": True},
        {"type": "html", "src": "https://www.trash-mail.com/inbox/", "retain": True},
        {"type": "custom", "src": "MailTemp", "scrape": True, "retain": True},
        {
            "type": "html",
            "src": "https://www.temporary-mail.net",
            "regex": re.compile(r"""<a.+?data-mailhost=\"@?([a-z0-9\.-]{1,128})\"""", re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://nospam.today",
            "regex": [
                re.compile(r"""wire:initial-data="(.+?domains[^\"]+)\""""),
                re.compile(r"""\&quot;domains\&quot;:\[([^\]]+)\]"""),
                re.compile(r"""\&quot;([^\&]+)\&quot;"""),
            ],
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://tempmail.plus/en/",
            "regex": re.compile(r"""<button type=\"button\" class=\"dropdown-item\">([^<]+)</button>""", re.I),
            "retain": True,
        },
        {
            "type": "html",
            # Nuxt app: live pool is injected via SSR state, fallback pool in __NUXT__.config.emailDomains
            "src": "https://10minutemail.one/",
            "regex": re.compile(r'\\?"((?:[a-z0-9-]+\.)+[a-z]{2,})\\?"', re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://5secmail.com/",
            "regex": re.compile(r'<option[^>]*value="([^"]+)"', re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://mailtemps.com/",
            "regex": re.compile(r'<option[^>]*value="((?:[a-z0-9-]+\.)+[a-z]{2,})"', re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://spamok.nl/demo" + generate_random_string(8),
            "regex": re.compile(r"""<option\s+value="([^"]+)">""", re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://tempr.email",
            "regex": re.compile(r"""<option\s+value[^>]*>@?([a-z\-\.\&#;\d+]+)\s*(\(PW\))?<\/option>""", re.I),
            "retain": True,
        },
        {
            "type": "html",
            "src": "https://yopmail.com/domain?d=all",
            "regex": [
                re.compile(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", re.I),
            ],
            "retain": True,
        },
    ]

    def __init__(
        self,
        options: Optional[Dict[str, Any]] = None,
        out_file: Optional[str] = None,
    ):
        """Initialize the DisposableHostGenerator.

        Args:
            options: Dictionary of configuration options.
            out_file: Path to output file (defaults to 'domains').
        """
        self.options = options or {}

        if not self.options.get("skip_src"):
            self.options["skip_src"] = []
        # Ensure skip_src is a list for type safety
        if not isinstance(self.options["skip_src"], list):
            self.options["skip_src"] = []

        log_level = logging.INFO if self.options.get("verbose") else logging.WARN
        if self.options.get("debug"):
            log_level = logging.DEBUG
        logging.basicConfig(format="%(levelname)s: %(message)s", level=log_level)

        logger = logging.getLogger("tldextract")
        logger.setLevel("WARNING")

        httpx_logger = logging.getLogger("httpx")
        httpx_logger.setLevel("WARNING")

        self.domains: Set[str] = set()
        self.legacy_domains: Set[str] = set()
        self.no_mx: List[str] = []
        self.old_domains: Set[str] = set()
        self.old_sha1: Set[str] = set()
        self.out_file = out_file or "domains"
        self.scrape: Set[str] = set()
        self.sha1: Set[str] = set()
        self.skip: Set[str] = set()
        self.grey: Set[str] = set()
        self.forwarding: Set[str] = set()
        self.forwarding_meta: Dict[str, dict] = {}
        self.maintained_whitelist: Set[str] = set()
        self.source_map: Dict[str, Union[Set[str], List[str]]] = {}
        self.domain_seen: Dict[str, Set[str]] = {}
        self.mx_fingerprint_matches: Dict[str, Set[str]] = {}

        retention_days = self.options.get("retention_days")
        self.retention_days = 30 if retention_days is None else int(retention_days)
        max_delta_ratio = self.options.get("max_delta_ratio")
        self.max_delta_ratio = 0.2 if max_delta_ratio is None else float(max_delta_ratio)

        # Copy class sources to instance to avoid mutating ClassVar
        self.sources = list(self.sources)

        if self.options.get("file"):
            self.sources.insert(0, {"type": "file", "src": self.options["file"]})

        if os.environ.get("DUSTMAIL_API_KEY"):
            self.sources.append({"type": "custom", "src": "Dustmail", "retain": True})

        if os.environ.get("MAILSLURP_API_KEY"):
            self.sources.append({"type": "custom", "src": "MailSlurp", "retain": True})

        if os.environ.get("FLARESOLVERR_URL"):
            self.sources.append({"type": "custom", "src": "TempMailOrg", "scrape": True, "retain": True})

        # Load remote URL if no custom list is defined
        if self.options.get("whitelist") is None:
            self.sources.insert(0, {"type": "whitelist", "src": DISPOSABLE_WHITELIST_URL})
            self.sources.insert(0, {"type": "whitelist_mailservices", "src": MAILSERVICES_URL})
            self.options["whitelist"] = "whitelist.txt"
        else:
            self.sources.insert(
                0,
                {
                    "type": "whitelist_file",
                    "src": self.options.get("whitelist"),
                    "ignore_not_exists": self.options.get("whitelist") == "whitelist.txt",
                },
            )

        if self.options.get("greylist") is None:
            self.sources.insert(0, {"type": "greylist", "src": DISPOSABLE_GREYLIST_URL})
        else:
            self.sources.insert(
                0,
                {
                    "type": "greylist_file",
                    "src": self.options.get("greylist"),
                    "ignore_not_exists": self.options.get("greylist") == "greylist.txt",
                },
            )

    def _fetch_data(self, source: Dict[str, Any]) -> bytes:
        """Fetch data from the specified source.

        Args:
            source: Source dictionary containing type and src information.

        Returns:
            Fetched data as bytes.
        """
        if source.get("type") in ("file", "whitelist_file", "greylist_file"):
            return fetch_file_source(source["src"], source.get("ignore_not_exists", False))
        elif source.get("type") == "custom":
            return getattr(self, f"_process{source['src']}")()
        elif source.get("type") == "ws":
            return fetch_websocket_source(source["src"])

        headers = {}
        if source.get("type") == "json":
            headers["Accept"] = "application/json, text/javascript, */*; q=0.01"
            headers["X-Requested-With"] = "XMLHttpRequest"

        return fetch_http_source(
            source["src"],
            headers,
            source.get("timeout", 3),
            max_retry=int(self.options.get("max_retry", 1)),
        )

    def _preprocess_sha1(self, data: bytes) -> None:
        """Preprocess SHA1 data.

        Args:
            data: Raw SHA1 hash data.
        """
        from .preprocessing.sha1 import preprocess_sha1

        preprocess_sha1(data, self.sha1)

    def _preprocess_data(self, source: Dict[str, Any], data: bytes) -> Optional[List[str]]:
        """Preprocess data based on source type.

        Args:
            source: Source dictionary with type information.
            data: Raw data to preprocess.

        Returns:
            List of preprocessed strings, or None if unhandled.
        """
        if isinstance(data, list):
            return data

        fmt = source["type"]

        if fmt == "sha1":
            self._preprocess_sha1(data)
            return []

        if fmt == "ws":
            from .preprocessing.websocket import preprocess_websocket

            return preprocess_websocket(data)

        if fmt == "html":
            from .preprocessing.html import preprocess_html

            return preprocess_html(data, source.get("regex"), source.get("encoding", "utf-8"))

        if fmt == "json":
            from .preprocessing.json import preprocess_json

            return preprocess_json(data, source.get("encoding", "utf-8"))

        if fmt == "whitelist_mailservices":
            from .preprocessing.mailservices import preprocess_mailservices

            return preprocess_mailservices(data, source.get("encoding", "utf-8"))

        # Handle file-based types (list, file, whitelist, greylist, etc.)
        if fmt in ("whitelist", "list", "file", "whitelist_file", "greylist", "greylist_file"):
            from .preprocessing.file import preprocess_file

            return preprocess_file(data, source.get("encoding", "utf-8"))

        return None

    def _apply_whitelist_entries(self, source: Dict[str, Any], data: bytes) -> None:
        """Apply whitelist entries, honoring "# expires on: YYYY-MM-DD" comments.

        Expired entries are ignored (e.g. temporary whitelist bridges while
        upstream removal is pending). Parsed from raw data since preprocessing
        strips comment lines.
        """
        today = datetime.date.today()
        pending_expiry: Optional[datetime.date] = None
        for raw in data.decode(source.get("encoding", "utf-8"), "replace").splitlines():
            line = raw.strip()
            m = re.match(r"^#\s*expires\s+on:\s*(\S+)", line, re.I)
            if m:
                try:
                    pending_expiry = datetime.date.fromisoformat(m.group(1))
                except ValueError:
                    logging.warning("Invalid expiry date in whitelist comment: %s", line)
                continue
            if not line or line.startswith("#"):
                continue
            host = line.lower().strip(" .,;@")
            expiry, pending_expiry = pending_expiry, None
            if expiry and expiry < today:
                logging.info("Ignoring expired whitelist entry: %s", host)
                continue
            if self.check_valid_domains(host):
                self.skip.add(host)

    def _postprocess_mailservices(self, source: Dict[str, Any], data: bytes, lines_filtered: List[str]) -> None:
        """Apply whitelist_mailservices: whitelist + grey tier + forwarding set."""
        from .preprocessing.mailservices import preprocess_mailservices_forwarding, preprocess_mailservices_grey

        self.skip.update(lines_filtered)
        self.maintained_whitelist.update(lines_filtered)
        for host in preprocess_mailservices_grey(data, source.get("encoding", "utf-8")) or []:
            if self.check_valid_domains(host):
                self.grey.add(host)
        for host, meta in (preprocess_mailservices_forwarding(data, source.get("encoding", "utf-8")) or {}).items():
            if self.check_valid_domains(host):
                self.forwarding.add(host)
                self.forwarding_meta[host] = meta

    def _postprocess_data(self, source: Dict[str, Any], data: bytes, lines: List[str]) -> Union[bool, Tuple[int, int]]:
        """Post-process data obtained from a source.

        Args:
            source: Source of the data.
            data: Raw data obtained from the source.
            lines: Preprocessed lines.

        Returns:
            True if source is whitelist/greylist, False if no results,
            or tuple of (added_count, found_count).
        """
        lines_filtered = self._filter_source_hosts(source, data, lines)

        if source["type"] in ("whitelist", "whitelist_file"):
            self._apply_whitelist_entries(source, data)
            return True

        if source["type"] == "sha1":
            self.skip.update(lines_filtered)
            return True

        if source["type"] == "whitelist_mailservices":
            self._postprocess_mailservices(source, data, lines_filtered)
            return True

        if source["type"] in ("greylist", "greylist_file"):
            self.grey.update(lines_filtered)
            return True

        if not lines_filtered:
            logging.warning("No results for source %s", source)
            return False

        self.source_map[source["src"]] = self.scrape if source.get("scrape") else lines_filtered
        self.domain_seen.setdefault(str(source["src"]), set()).update(lines_filtered)

        added_domains, added_scrape_domains = self._merge_domains(source, lines_filtered)

        logging.debug("Example domain: %s", lines_filtered[0])

        if source.get("scrape"):
            logging.debug("Added %s scraped domains: %s", len(added_scrape_domains), added_scrape_domains)
            return len(added_scrape_domains), len(lines_filtered)

        return added_domains, len(lines_filtered)

    def _filter_source_hosts(self, source: Dict[str, Any], data: bytes, lines: List[str]) -> List[str]:
        """Normalize source lines to valid domains.

        Falls back to a domain regex over the raw data when no valid lines are
        found, and strips the source's own hostname artifacts for html sources.
        """
        lines_filtered = [line.lower().strip(" .,;@") for line in lines]
        lines_filtered = list(filter(self.check_valid_domains, lines_filtered))

        if not lines_filtered:
            fallback_lines = [match.lower().strip(" .,;@") for match in DOMAIN_SEARCH_RE.findall(str(data))]
            lines_filtered = list(filter(self.check_valid_domains, fallback_lines))

        if source["type"] == "html":
            src_host = urlparse(str(source.get("src", ""))).hostname
            if src_host:
                src_host = src_host.lower()
                lines_filtered = [host for host in lines_filtered if host == src_host or not src_host.endswith(host) or src_host.endswith("." + host)]

        return lines_filtered

    def _merge_domains(self, source: Dict[str, Any], lines_filtered: List[str]) -> Tuple[int, List[str]]:
        """Merge validated hosts into domains/legacy/sha1/scrape sets.

        Returns:
            Tuple of (number of newly added domains, list of new scrape domains).
        """
        added_domains = 0
        added_scrape_domains: List[str] = []
        for host in lines_filtered:
            if host not in self.domains:
                self.domains.add(host)
                added_domains += 1

            self.legacy_domains.add(host)

            try:
                self.sha1.add(hashlib.sha1(host.encode("idna")).hexdigest())  # nosec B324 - SHA1 used for domain hashing, not security
            except Exception:  # nosec B110 - Intentional fallback for encoding errors
                pass

            if source.get("scrape") and host not in self.scrape:
                self.scrape.add(host)
                added_scrape_domains.append(host)
        return added_domains, added_scrape_domains

    def process(self, source: Dict[str, Any]) -> bool:
        """Process the given source and generate disposable data.

        Args:
            source: Dictionary containing source information.

        Returns:
            True if process was successful, False otherwise.
        """
        logging.debug("Process %s (%s)", source["src"], source["type"])
        if self.options.get("skip_scrape") and source.get("scrape"):
            logging.debug("Skipping scraping source %s", source["src"])
            source["scrape"] = False

        max_scrape = 80
        scrape_max_retry = 3
        scrape_count = 0
        self.scrape = set()
        scrape_retry = 0

        while scrape_count < max_scrape:
            data = self._fetch_data(source)
            if data is None:
                logging.warning("No results by %s", source["src"])
                return False

            logging.debug("Fetched %s bytes", len(data))
            lines = self._preprocess_data(source, data)
            if lines is None:
                return False

            res = self._postprocess_data(source, data, lines)
            if isinstance(res, bool):
                return res

            (processed_entries, found_entries) = res

            logging.debug("Processed %s entries (%s found)", processed_entries, found_entries)
            if source.get("scrape"):
                if processed_entries:
                    scrape_retry = 0
                else:
                    scrape_retry += 1
                    if scrape_retry > scrape_max_retry:
                        return True
                time.sleep(source.get("timeout", 8))
                continue
            return True
        return False

    def _processTempmailo(self) -> Optional[List[str]]:
        """Fetch disposable email domains from tempmailo.com.

        Returns:
            List of domain strings, or None if request fails.
        """
        from .sources.http import fetch_http_source_raw

        res = fetch_http_source_raw("https://tempmailo.com/")
        if res is None:
            return None

        cookies = {}
        for ky, vl in res.headers.items():
            if ky.lower() != "set-cookie":
                continue

            (ck_name, ck_data) = vl.split("=", 1)
            if ck_name.startswith("__"):
                continue
            (ck_value, _) = ck_data.split(";", 1)
            cookies[ck_name] = ck_value

        body = res.read().decode("utf8")

        f = re.search('name="__RequestVerificationToken".+?value="([^"]+)"', body)
        if not f:
            logging.warning("Failed to fetch __RequestVerificationToken")
            return None

        headers = {
            "requestverificationtoken": f[1],
            "accept": "application/json, text/plain, */*",
            "x-requested-with": "XMLHttpRequest",
            "referer": "https://tempmailo.com/",
            "cookie": "; ".join([f"{ky}={vl}" for ky, vl in cookies.items()]),
        }

        data = fetch_http_source("https://tempmailo.com/changemail", headers)
        if not data:
            logging.warning("Failed to fetch https://tempmailo.com/changemail endpoint")
            return None

        lines = []
        for line in data.splitlines():
            (_, domain) = line.decode("utf8").split("@", 1)
            lines.append(domain)

        return lines

    def _processTempamail(self) -> Optional[List[str]]:
        """Fetch disposable email domains from the tempamail.com webapp API.

        Returns:
            List of domain strings, or None if request fails.
        """
        try:
            client = httpx.post(
                "https://api.tempamail.com/webapp/client/create",
                json={"app_uuid": "a5x-cj6a-ka1q"},
                timeout=15,
            ).json()
            res = httpx.post(
                "https://api.tempamail.com/webapp/domains",
                json={"uuid": client["client"]["uuid"]},
                timeout=15,
            ).json()
            return [d["name"] for d in res.get("domains", []) if d.get("name")]
        except Exception as e:
            logging.warning("Failed to fetch tempamail.com domains: %s", e)
            return None

    def _processYYDSMail(self) -> Optional[List[str]]:
        """Fetch public domains from the YYDS Mail platform (215.im).

        YYDS Mail lets users point their own domains at a shared MX
        (smtp.215.im), so the front domains churn constantly. The public
        API exposes the selectable domain pool at GET /v1/domains - see
        https://maliapi.215.im/v1/llms.txt.

        Returns:
            List of domain strings, or None if request fails.
        """
        try:
            res = httpx.get("https://maliapi.215.im/v1/domains", timeout=15).json()
            return [d["domain"] for d in res.get("data", []) if d.get("domain") and d.get("isPublic")]
        except Exception as e:
            logging.warning("Failed to fetch maliapi.215.im domains: %s", e)
            return None

    def _processTenMinutesEmail(self) -> Optional[List[str]]:
        """Fetch the mailbox domain assigned by 10minutes.email.

        The webapp creates one inbox per call via POST /api/emails and the
        response carries the assigned address. The API rejects incomplete
        header sets with a 403 "suspected automation", so the browser
        headers (notably x-origin-domain) are required. Called repeatedly
        via the scrape loop to cover the rotating domain pool.

        Returns:
            Single-element list with the assigned domain, or None on failure.
        """
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.5",
            "x-origin-domain": "https://www.10minutes.email",
            "Origin": "https://www.10minutes.email",
            "Referer": "https://www.10minutes.email/",
        }
        try:
            res = httpx.post("https://api.10minutes.email/api/emails", headers=headers, json={}, timeout=15).json()
            domain = str(res.get("email") or "").rpartition("@")[2].lower()
            if not domain:
                logging.warning("10minutes.email response has no email: %s", res)
                return None
            return [domain]
        except Exception as e:
            logging.warning("Failed to fetch 10minutes.email domain: %s", e)
            return None

    def _processTempmailPro(self) -> Optional[List[str]]:
        """Fetch the public inbox domains offered by tempmailpro.io.

        The webapp builds addresses client-side via generateRandomEmail(),
        which embeds the public domain(s) in a lazily loaded bundle chunk.
        We scan the homepage chunks for that generator, extract every
        ``@domain`` template, and verify each candidate against the public
        activate-session endpoint (it rejects foreign domains with
        FORBIDDEN_DOMAIN). Paid "custom domains" are user-owned and never
        enter this public pool.

        Returns:
            List of verified public domains, or None on failure.
        """
        candidates = {"tempmailpro.io"}
        candidates.update(self._tmppro_bundle_domains())
        verified = [d for d in sorted(candidates) if self._tmppro_accepts(d)]
        if not verified:
            logging.warning("No domains verified for tempmailpro.io")
            return None
        return verified

    def _tmppro_bundle_domains(self) -> Set[str]:
        """Extract @domain templates from the tempmailpro.io webapp bundle."""
        domains: Set[str] = set()
        try:
            html = remoteData.fetch_http("https://tempmailpro.io/", timeout=15)
            chunks = re.findall(r'src="(/_next/static/chunks/[^"]+\.js)"', html.decode("utf-8", "replace")) if html else []
            for chunk in chunks:
                data = remoteData.fetch_http(f"https://tempmailpro.io{chunk}", timeout=15)
                if not data or b"generateRandomEmail" not in data:
                    continue
                domains.update(re.findall(r"@([a-z0-9.-]+\.[a-z]{2,})", data.decode("utf-8", "replace"), re.I))
        except Exception as e:
            logging.debug("tempmailpro.io bundle scan failed: %s", e)
        return domains

    def _tmppro_accepts(self, domain: str) -> bool:
        """Probe whether tempmailpro.io accepts mailboxes under the domain."""
        try:
            res = httpx.post(
                "https://tempmailpro.io/api/emails/activate-session",
                json={"address": f"probe-{generate_random_string(8)}@{domain}"},
                timeout=15,
            ).json()
            return res.get("success") is True
        except Exception as e:
            logging.debug("tempmailpro.io probe for %s failed: %s", domain, e)
            return False

    def _processEmailnator(self) -> Optional[List[str]]:
        """Sample the lookalike-domain pool of emailnator.com (Gmailnator).

        ids=1 selects the "Domain" generator mode, which draws from a
        rotating pool of provider-owned domains (mydefipet.live, psnator.com,
        smartnator.com, tmpmailtor.com, ...). ids 2/3/8 mint real gmail.com /
        googlemail.com addresses that no domain list can cover, so only the
        domain pool is collected. Called repeatedly via the scrape loop.

        Returns:
            Single-element list with the sampled domain, or None on failure.
        """
        try:
            res = httpx.post(
                "https://www.emailnator.com/api/generate-email",
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
                    "Content-Type": "application/json",
                    "Referer": "https://www.emailnator.com/",
                },
                json={"ids": [1]},
                timeout=15,
            ).json()
            domain = str(res.get("email") or "").rpartition("@")[2].lower()
            if not domain:
                logging.warning("emailnator.com response has no email: %s", res)
                return None
            return [domain]
        except Exception as e:
            logging.warning("Failed to fetch emailnator.com domain: %s", e)
            return None

    def _processTmpAl(self) -> Optional[List[str]]:
        """Fetch the domain pool of tmp.al (luxusmail.org successor).

        The Android app's API issues anonymous JWTs: GET /api/auth yields an
        access token, then GET /api/domains returns the current pool as a
        JSON array. Pool domains run on the dedicated mail.tmp.al backend.

        Returns:
            List of current pool domains, or None on failure.
        """
        ua = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"}
        for attempt in range(3):
            try:
                if attempt:
                    time.sleep(2)
                token = httpx.get("https://tmp.al/api/auth", headers=ua, timeout=15).json().get("access_token")
                if not token:
                    continue
                res = httpx.get(
                    "https://tmp.al/api/domains",
                    headers={**ua, "Authorization": f"Bearer {token}"},
                    timeout=15,
                ).json()
                domains = [str(d).lower() for d in res if isinstance(d, str)] if isinstance(res, list) else []
                if domains:
                    return sorted(domains)
            except Exception as e:
                logging.debug("tmp.al attempt %d failed: %s", attempt + 1, e)
        logging.warning("Failed to fetch tmp.al domains after 3 attempts")
        return None

    def _processTestinatorEmail(self) -> Optional[List[str]]:
        """Verify the testinator.email wildcard-mail service is live.

        Every subdomain (teamNNNNNN.testinator.email) accepts mail via a
        wildcard MX while the apex has no MX/A of its own - so the domain
        is emitted only while fetch_MX's wildcard probe confirms ingress.

        Returns:
            The base domain when reachable, or None when the service is gone.
        """
        if fetch_MX("testinator.email")[1]:
            return ["testinator.email"]
        logging.warning("testinator.email wildcard MX no longer resolves")
        return None

    def _processTempFwd(self) -> Optional[List[str]]:
        """Verify the tempfwd.com burner-inbox service is live.

        tempfwd.com issues disposable inboxes on its single apex domain
        (MX mail.tempfwd.com); no domain pool to sample, so the domain is
        emitted only while its MX confirms ingress.

        Returns:
            The base domain when reachable, or None when the service is gone.
        """
        if fetch_MX("tempfwd.com")[1]:
            return ["tempfwd.com"]
        logging.warning("tempfwd.com MX no longer resolves")
        return None

    def _processKukuLu(self) -> Optional[List[str]]:
        """Fetch the rotating domain pool of kuku.lu.

        The mobile UI (m.kuku.lu/ja.php) renders the address-creation
        form with the full current pool as @domain entries in the HTML
        (adadad.uk, instaddr.ch, via.tokyo.jp, ...). The pool rotates,
        so the source is retained to keep rotated-out members covered.

        Returns:
            List of pool domains, or None on failure.
        """
        try:
            html = remoteData.fetch_http(
                "https://m.kuku.lu/ja.php",
                headers={"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"},
                timeout=15,
            )
            if not html:
                return None
            domains = sorted({d.lower() for d in re.findall(r"@([a-z0-9.-]+\.[a-z]{2,})", html.decode("utf-8", "replace"))})
            if domains:
                return domains
            logging.warning("kuku.lu page returned no domains")
            return None
        except Exception as e:
            logging.warning("Failed to fetch kuku.lu domains: %s", e)
            return None

    def _processOnetimeMail(self) -> Optional[List[str]]:
        """Sample the rotating domain of onetime-mail.com.

        GET /?q=make2 mints a fresh one-week address on whatever domain
        the service currently rotates to (e.g. 1t-mail.com). Called
        repeatedly via the scrape loop; retain accumulates the pool.

        Returns:
            Single-element list with the sampled domain, or None on failure.
        """
        try:
            html = remoteData.fetch_http(
                "https://www.onetime-mail.com/?q=make2",
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"},
                timeout=15,
            )
            if not html:
                return None
            match = re.search(r"[\w.+-]+@([\w.-]+\.[a-z]{2,})", html.decode("utf-8", "replace"))
            domain = match.group(1).lower() if match else ""
            if domain:
                return [domain]
            logging.warning("onetime-mail.com returned no address")
            return None
        except Exception as e:
            logging.warning("Failed to fetch onetime-mail.com domain: %s", e)
            return None

    def _processFifteenQM(self) -> Optional[List[str]]:
        """Sample the rotating domain of 15qm.com.

        GET /sp/?act=sevin mints a fresh 15-minute address and 302s to
        the recv inbox carrying it (PHP session via redirect cookie
        jar). The pool uses dea-* domains (dea-21olympic.com,
        dea-love.net, idea-mail.*). Called repeatedly via the scrape
        loop; retain accumulates the pool.

        Returns:
            Single-element list with the sampled domain, or None on failure.
        """
        try:
            res = httpx.get(
                "http://15qm.com/sp/?act=sevin",
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"},
                follow_redirects=True,
                timeout=15,
            )
            match = re.search(r"[\w.+-]+@([\w.-]+\.[a-z]{2,})", res.text)
            domain = match.group(1).lower() if match else ""
            if domain:
                return [domain]
            logging.warning("15qm.com returned no address")
            return None
        except Exception as e:
            logging.warning("Failed to fetch 15qm.com domain: %s", e)
            return None

    def _processBoomlify(self) -> Optional[List[str]]:
        """Fetch the public domain pool of boomlify.com.

        The temp-mail service exposes its free pool unauthenticated via
        GET https://v1.boomlify.com/domains/public - a JSON array of
        objects carrying ``domain`` plus is_active/is_edu/expires_at
        metadata. Pool members rotate (kuromee.com, zikzak.site,
        nondon.store, fake-yahoo punycode domains), so the source is
        retained to keep rotated-out members covered.

        Returns:
            List of active pool domains, or None on failure.
        """
        try:
            res = httpx.get(
                "https://v1.boomlify.com/domains/public",
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"},
                timeout=15,
            ).json()
            if not isinstance(res, list):
                logging.warning("boomlify.com /domains/public returned %s", type(res).__name__)
                return None
            domains = {str(e["domain"]).lower() for e in res if isinstance(e, dict) and e.get("is_active") and isinstance(e.get("domain"), str)}
            return sorted(domains) or None
        except Exception as e:
            logging.warning("Failed to fetch boomlify.com domains: %s", e)
            return None

    def _processTempmailFish(self) -> Optional[List[str]]:
        """Fetch the public domain pool of tempmail.fish.

        The temp-mail service exposes its domain catalog unauthenticated via
        GET https://api.tempmail.fish/emails/domains - a JSON array of objects
        carrying ``domain`` plus an ``isPremium`` flag. Premium entries are
        masked by the API (``coo***er.com``) and filtered out here. Pool
        members rotate (clearbeam.pro, calmriver.info, frostypeak.info at
        implementation time), so the source is retained to keep rotated-out
        members covered.

        Returns:
            List of pool domains, or None on failure.
        """
        try:
            res = httpx.get(
                "https://api.tempmail.fish/emails/domains",
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"},
                timeout=15,
            ).json()
            if not isinstance(res, list):
                logging.warning("tempmail.fish /emails/domains returned %s", type(res).__name__)
                return None
            domains = {str(e["domain"]).lower() for e in res if isinstance(e, dict) and isinstance(e.get("domain"), str) and "*" not in e["domain"]}
            return sorted(domains) or None
        except Exception as e:
            logging.warning("Failed to fetch tempmail.fish domains: %s", e)
            return None

    def _processGPTMail(self) -> Optional[List[str]]:
        """Fetch the public domain pool of GPTMail (mail.chatgpt.org.uk).

        The temp-mail service exposes its pool unauthenticated via
        GET https://mail.chatgpt.org.uk/api/domains/public - a JSON object
        with ``data.domains`` (``domain_name`` plus is_active/visibility)
        and ``data.subdomains`` (per-domain ``children``/``exclusions``
        hostnames). Pool membership requires pointing MX at
        email.chatgpt.org.uk (also reachable as email.gravityengine.cc),
        which the provider verifies. Entries rotate and anyone may submit
        domains - including free-DDNS subdomains and junk like reverse-DNS
        zones - so ``.arpa`` names are dropped and the source is retained
        to keep rotated-out members covered.

        Returns:
            Sorted list of public pool domains, or None on failure.
        """
        try:
            res = httpx.get(
                "https://mail.chatgpt.org.uk/api/domains/public",
                headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"},
                timeout=15,
            ).json()
            return self._gptmail_pool_domains(res)
        except Exception as e:
            logging.warning("Failed to fetch chatgpt.org.uk domains: %s", e)
            return None

    @staticmethod
    def _gptmail_pool_entry(entry: Any) -> Optional[str]:
        """Normalize one ``data.domains`` entry to a public pool domain."""
        if isinstance(entry, dict) and entry.get("is_active") and entry.get("visibility") == "public" and isinstance(entry.get("domain_name"), str):
            return entry["domain_name"].lower()
        return None

    def _gptmail_pool_domains(self, res: Any) -> Optional[List[str]]:
        """Parse the /api/domains/public payload into pool domain names.

        Collects active ``data.domains`` entries plus ``subdomains[].children``
        hostnames (additional mail hosts under non-wildcard domains), minus
        ``exclusions`` and ``.arpa`` junk names.

        Returns:
            Sorted list of pool domains, or None on unexpected payload.
        """
        data = res.get("data") if isinstance(res, dict) else None
        if not isinstance(data, dict) or not isinstance(data.get("domains"), list):
            logging.warning("chatgpt.org.uk /api/domains/public returned unexpected payload")
            return None
        domains = {d for d in (self._gptmail_pool_entry(e) for e in data["domains"]) if d}
        excluded = set()
        for sub in data.get("subdomains") or []:
            if not isinstance(sub, dict):
                continue
            domains.update(str(c).lower() for c in sub.get("children") or [] if isinstance(c, str))
            excluded.update(str(e).lower() for e in sub.get("exclusions") or [])
        return sorted(d for d in domains - excluded if not d.endswith(".arpa")) or None

    def _processFiveMinMail(self) -> Optional[List[str]]:
        """Sample the address pool of 5minmail.com.

        POST /generate mints an ephemeral address on the provider's current
        pool domain (blenro.com, zelnro.com, ...). The pool rotates, so it
        is sampled repeatedly via the scrape loop and retained.

        Returns:
            Single-element list with the sampled domain, or None on failure.
        """
        try:
            res = httpx.post(
                "https://5minmail.com/generate",
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
                    "Content-Type": "application/json",
                    "Referer": "https://5minmail.com/",
                },
                json={},
                timeout=15,
            ).json()
            domain = str(res.get("email") or "").rpartition("@")[2].lower()
            if not domain:
                logging.warning("5minmail.com response has no email: %s", res)
                return None
            return [domain]
        except Exception as e:
            logging.warning("Failed to fetch 5minmail.com domain: %s", e)
            return None

    def _processMailper(self) -> Optional[List[str]]:
        """Fetch the public domain pool of mailper.com.

        The disposable-mailbox service exposes its pool through an
        unauthenticated GraphQL ``publicDomains`` query.

        Returns:
            List of public pool domains, or None on failure.
        """
        try:
            res = httpx.post(
                "https://api.mailper.com/graphql",
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
                    "Content-Type": "application/json",
                },
                json={"query": "query PublicDomains { publicDomains { domain } }"},
                timeout=15,
            ).json()
            items = res.get("data", {}).get("publicDomains") or []
            domains = {str(e["domain"]).lower() for e in items if isinstance(e, dict) and isinstance(e.get("domain"), str)}
            return sorted(domains) or None
        except Exception as e:
            logging.warning("Failed to fetch mailper.com domains: %s", e)
            return None

    @staticmethod
    def _fakemail_app_token() -> str:
        """Build the fakemail.app bearer token used by the Android app."""
        marker = "Y2hhbWVfaHR0ZDE="
        device_id = hashlib.sha256(os.urandom(16)).hexdigest()
        payload = f"{marker}|{int(time.time() * 1000)}|{device_id}".encode("utf-8")
        key = b"bulubulu321".ljust(32, b"0")
        iv = os.urandom(16)

        padder = padding.PKCS7(128).padder()
        plaintext = padder.update(payload) + padder.finalize()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return base64.b64encode(iv + ciphertext).decode("ascii")

    def _processFakemailApp(self) -> Optional[List[str]]:
        """Fetch the rotating domain pool of fakemail.app.

        The Android app exposes its current mailbox domains through
        GET /v1/api/inbox/domains. Requests need a bearer token built from the
        app-embedded AES key plus an arbitrary sha256 device id; no account or
        mailbox is created. Pool members rotate, so this source is retained.

        Returns:
            Sorted list of current pool domains, or None on failure.
        """
        try:
            res = httpx.get(
                "https://fakemail.app/v1/api/inbox/domains",
                headers={
                    "Authorization": f"Bearer {self._fakemail_app_token()}",
                    "Referer": "App",
                    "Accept": "application/json",
                    "User-Agent": "Dart/3.14 (dart:io)",
                },
                timeout=15,
            ).json()
            if not isinstance(res, dict) or res.get("ok") is not True or not isinstance(res.get("domains"), list):
                logging.warning("fakemail.app /inbox/domains returned unexpected payload: %s", res)
                return None
            domains = {str(e["domain"]).lower() for e in res["domains"] if isinstance(e, dict) and isinstance(e.get("domain"), str)}
            return sorted(domains) or None
        except Exception as e:
            logging.warning("Failed to fetch fakemail.app domains: %s", e)
            return None

    def _fakemail_generator_domains(self, base_url: str) -> Optional[List[str]]:
        """Fetch the mailbox domain pool of a Fake Mail Generator network site.

        All sites of this family (emailfake.com, email-fake.com, tempm.com,
        mail-fake.com, generator.email, mail-temp.com) share one template:
        the homepage embeds an ``api-token`` meta tag and the selectable
        domain pool is served by ``/api/domains.php`` (requires the token
        plus a same-origin Referer, otherwise 403 "Origin/Referer
        required"). Each entry's ``ascii`` field is a usable domain; a
        non-empty ``wc`` marks the entry as a wildcard of that base domain.

        Args:
            base_url: Site origin, e.g. "https://emailfake.com".

        Returns:
            List of mailbox domains, or None on failure.
        """
        try:
            page = remoteData.fetch_http(base_url + "/", timeout=15)
            m = re.search(rb'meta name="api-token" content="([^"]+)"', page or b"")
            if not m:
                logging.warning("No api-token found on %s", base_url)
                return None
            res = httpx.get(
                base_url + "/api/domains.php",
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
                    "Referer": base_url + "/",
                    "X-API-Token": m.group(1).decode("ascii", "replace"),
                },
                timeout=15,
            ).json()
            domains = set()
            for entry in res if isinstance(res, list) else []:
                if isinstance(entry, dict):
                    domains.add(str(entry.get("ascii") or ""))
                    domains.add(str(entry.get("wc") or ""))
            return sorted(d for d in domains if d) or None
        except Exception as e:
            logging.warning("Failed to fetch domains from %s: %s", base_url, e)
            return None

    def _processEmailfake(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://emailfake.com")

    def _processEmailFake(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://email-fake.com")

    def _processTempm(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://tempm.com")

    def _processMailFake(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://mail-fake.com")

    def _processGeneratorEmail(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://generator.email")

    def _processMailTemp(self) -> Optional[List[str]]:
        return self._fakemail_generator_domains("https://mail-temp.com")

    def _processDustmail(self) -> Optional[List[str]]:
        """Fetch shared inbox domains from dustmail.net (requires DUSTMAIL_API_KEY).

        Returns:
            List of domain strings, or None if request fails.
        """
        try:
            res = httpx.post(
                "https://dustmail.net/api/v1/inbox",
                headers={"Authorization": f"Bearer {os.environ['DUSTMAIL_API_KEY']}"},
                timeout=15,
            ).json()
            return [d for d in res.get("meta", {}).get("available_domains", []) if d]
        except Exception as e:
            logging.warning("Failed to fetch dustmail.net domains: %s", e)
            return None

    def _processMailSlurp(self) -> Optional[List[str]]:
        """Fetch the provider-owned domain pool of mailslurp.com (requires MAILSLURP_API_KEY).

        GET https://api.mailslurp.com/domains/mailslurp-domains is documented as
        listing "all MailSlurp domains used with non-custom email addresses" and
        returns ``{"domainGroups": [{"label": ..., "domains": [{"domainName": ...}]}]}``
        with group labels DEFAULT, DOMAIN_POOL and CUSTOM. Only non-CUSTOM
        groups are collected: custom domains are customer-linked and must never
        be treated as disposable. The pool grows over time (zazamail.link,
        slurpbox.link, slurpinbox.com were registered through 2026), so the
        source is retained to keep rotated-out members covered.

        Returns:
            Sorted list of provider pool domains, or None on failure.
        """
        try:
            res = httpx.get(
                "https://api.mailslurp.com/domains/mailslurp-domains",
                headers={"x-api-key": os.environ["MAILSLURP_API_KEY"]},
                timeout=15,
            ).json()
            if not isinstance(res, dict) or not isinstance(res.get("domainGroups"), list):
                logging.warning("mailslurp mailslurp-domains returned unexpected payload")
                return None
            domains = set()
            for group in res["domainGroups"]:
                if not isinstance(group, dict) or group.get("label") == "CUSTOM" or not isinstance(group.get("domains"), list):
                    continue
                for entry in group["domains"]:
                    if isinstance(entry, dict) and isinstance(entry.get("domainName"), str):
                        domains.add(entry["domainName"].lower())
            return sorted(domains) or None
        except Exception as e:
            logging.warning("Failed to fetch mailslurp.com domains: %s", e)
            return None

    def _processAdGuardTempMail(self) -> Optional[List[str]]:
        """Fetch a list of disposable email domains from AdGuard Temp Mail.

        Note: AdGuard Temp Mail uses dynamic JavaScript loading and may require
        CAPTCHA, so we maintain a list of known domains from this service.

        Returns:
            List of domain strings.
        """
        # Known domains used by AdGuard Temp Mail service
        # These are observed domains from the service
        known_domains = [
            "protectsmail.net",
            "rapidletter.net",
            "concu.net",
        ]

        # Try to fetch additional domains from the page if possible
        try:
            data = remoteData.fetch_http("https://tempmail.adguard.com/", timeout=5)
            if data:
                html_content = data.decode("utf-8")

                # Look for domain patterns in the HTML
                domain_matches = re.findall(r"@([a-z0-9.-]+\.[a-z]{2,})", html_content, re.I)
                if domain_matches:
                    known_domains.extend(domain_matches)

                # Also check for domains in JavaScript variables or data attributes
                js_domains = re.findall(
                    r'domain["\']?\s*:\s*["\']([a-z0-9.-]+\.[a-z]{2,})["\']',
                    html_content,
                    re.I,
                )
                if js_domains:
                    known_domains.extend(js_domains)
        except Exception as e:
            logging.debug("Could not fetch dynamic domains from AdGuard: %s", e)

        return list(set(known_domains))

    def _processTmailor(self) -> Optional[List[str]]:
        """Fetch a list of disposable email domains from tmailor.com.

        Note: Tmailor uses dynamic domain generation. This scraper attempts to
        fetch domains from the service by sampling newly created addresses.

        Returns:
            List of domain strings.
        """
        headers = {
            "accept": "*/*",
            "accept-language": "en-US,en;q=0.5",
            "content-type": "application/json",
            "origin": "https://tmailor.com",
            "referer": "https://tmailor.com/en/",
            "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
        }

        max_attempts = 15
        domains: List[str] = []

        for _ in range(max_attempts):
            payload = {
                "action": "newemail",
                "curentToken": "",
            }
            try:
                data = remoteData.fetch_http_post("https://tmailor.com/api", headers=headers, json_data=payload, timeout=8)
            except Exception as exc:  # pragma: no cover - network quirks
                logging.debug("Failed to talk to tmailor API: %s", exc)
                continue

            if not data:
                continue

            try:
                resp = json.loads(data.decode("utf-8"))
            except Exception as exc:
                logging.debug("Invalid JSON from tmailor: %s", exc)
                continue

            email = resp.get("email")
            if not email:
                continue

            _, _, domain = email.partition("@")
            if domain and self.check_valid_domains(domain):
                domains.append(domain)

        domains = list(set(domains))
        if not domains:
            logging.warning("No domains found for tmailor.com")

        return domains

    def _processTempmailNinja(self) -> Optional[List[str]]:
        """Fetch disposable email domains from tempmail.ninja via its Socket.IO backend.

        The webapp is a Nuxt SPA that talks to a Socket.IO service at
        tm-app.solucioneswc.com:2083. The `get_domains` event returns the
        selectable domain pool for a given `domainType`; we query a small
        range and merge all pools. The auto-assigned mailbox pool is separate:
        `get_guest_user_data` with a null token creates a guest session bound
        to the socket, after which `generate_temp_mail` returns a fresh
        mailbox whose domain we also collect.

        Returns:
            List of domain strings, or None if the backend is unreachable.
        """
        ws_url = "wss://tm-app.solucioneswc.com:2083/socket.io/?locale=en&EIO=4&transport=websocket"
        domain_types = range(6)
        gen_id = len(domain_types) + 1
        domains: Set[str] = set()
        try:
            ws = create_connection(ws_url, origin="https://tempmail.ninja", timeout=15)
            try:

                def recv_text() -> str:
                    m = ws.recv()
                    return m.decode("utf-8", "replace") if isinstance(m, bytes) else m

                ws.recv()  # Engine.IO open packet: 0{...}
                ws.send("40")  # Socket.IO connect
                ws.recv()  # connect ack: 40{...} (or 44 error)

                # bootstrap a guest session so generate_temp_mail works
                ws.send('420["get_guest_user_data",{"token":null}]')
                ws.settimeout(10)
                try:
                    msg = ""
                    while not msg.startswith("43"):
                        msg = recv_text()
                except Exception as e:
                    logging.debug("tempmail.ninja guest session bootstrap failed: %s", e)

                for req_id, domain_type in enumerate(domain_types, 1):
                    ws.send(f'42{req_id}["get_domains",{{"domainType":{domain_type}}}]')
                ws.send(f'42{gen_id}["generate_temp_mail"]')

                ws.settimeout(15)
                acks = 0
                expected = len(domain_types) + 1
                deadline = time.time() + 20
                while acks < expected and time.time() < deadline:
                    try:
                        msg = recv_text()
                    except Exception:
                        break
                    if msg == "2":  # Engine.IO ping -> pong
                        ws.send("3")
                        continue
                    if self._ninja_handle_ack(msg, gen_id, domains):
                        acks += 1
            finally:
                ws.close()
        except Exception as e:
            logging.warning("Failed to fetch tempmail.ninja domains: %s", e)
            return None

        if not domains:
            logging.warning("No domains found for tempmail.ninja")

        return sorted(domains)

    def _ninja_handle_ack(self, msg: str, gen_id: int, domains: Set[str]) -> bool:
        """Handle one tempmail.ninja Socket.IO message.

        Args:
            msg: Raw text frame.
            gen_id: Request id of the ``generate_temp_mail`` call.
            domains: Set to collect domains into.

        Returns:
            True if the message was a request ack (``43<id>[...]``), False for
            pings, server events and other non-ack frames.
        """
        m = re.match(r"43(\d+)(\[.*\])$", msg, re.S)
        if not m:
            return False  # server events like connection_warning
        try:
            payload = json.loads(m.group(2))
        except ValueError:
            return True
        if not payload or not isinstance(payload[0], dict):
            return True
        if int(m.group(1)) == gen_id:
            domain = (payload[0].get("emailData") or {}).get("domain")
            if domain:
                domains.add(domain.lower())
            return True
        for entry in payload[0].get("domains") or []:
            name = entry.get("name")
            if name and entry.get("status") == 1:
                domains.add(name.lower())
        return True

    def _processTempMailOrg(self) -> Optional[List[str]]:
        """Fetch the currently assigned mailbox domain from temp-mail.org via FlareSolverr.

        temp-mail.org assigns one rotating domain per session and its public
        domain API is stale (issue #260). POST https://web2.temp-mail.org/mailbox
        through FlareSolverr creates a fresh mailbox and returns its domain.

        When FLARESOLVERR_PROXIES is set (comma-separated proxy URLs), one
        request per proxy is sent - each egresses from a different IP, so the
        per-IP rate limit does not collide and each request may land in a
        different rotation window. Without proxies, a few spaced attempts can
        still catch a mid-run rotation; the backend rate-limits per IP, so we
        stop on failure.

        Returns:
            List of domain strings, or None if unreachable.
        """
        proxies = [p.strip() for p in os.environ.get("FLARESOLVERR_PROXIES", "").split(",") if p.strip()]
        domains: Set[str] = set()
        if proxies:
            for proxy in proxies:
                domain = self._tempmailorg_sample(proxy)
                if domain:
                    domains.add(domain)
        else:
            for _ in range(5):
                domain = self._tempmailorg_sample()
                if not domain:
                    break  # rate limited or unreachable
                domains.add(domain)
                time.sleep(20)

        if not domains:
            logging.warning("No domains found for temp-mail.org")
            return None

        return sorted(domains)

    def _tempmailorg_sample(self, proxy: Optional[str] = None) -> Optional[str]:
        """Create one mailbox on temp-mail.org and return its domain."""
        try:
            data = remoteData.fetch_flaresolverr("https://web2.temp-mail.org/mailbox", timeout=45, post_data="{}", proxy=proxy)
        except Exception as e:
            logging.debug("temp-mail.org mailbox request failed: %s", e)
            return None
        m = re.search(rb'"mailbox"\s*:\s*"[^"@]*@([a-z0-9.-]+\.[a-z]{2,})"', data or b"")
        if not m:
            return None
        return m.group(1).decode().lower()

    def read_files(self) -> None:
        """Read and compare to current (old) domains file."""
        self.old_domains = set()
        try:
            with open(f"{self.out_file}.txt") as f:
                for line in f:
                    self.old_domains.add(line.strip())
        except FileNotFoundError:
            # Expected on first run - optional file may not exist yet
            pass

        self.old_sha1 = set()
        try:
            with open(f"{self.out_file}_sha1.txt") as f:
                for line in f:
                    self.old_sha1.add(line.strip())
        except FileNotFoundError:
            # Expected on first run - optional file may not exist yet
            pass

        self.legacy_domains = set()
        try:
            with open(f"{self.out_file}_legacy.txt") as f:
                for line in f:
                    self.legacy_domains.add(line.strip())
        except FileNotFoundError:
            # Expected on first run - optional file may not exist yet
            pass

    def _source_retains(self, source: Dict[str, Any]) -> bool:
        """Whether a source's seen domains are retained across runs.

        Opt-in per source via the ``retain`` flag - set on sources we crawl
        ourselves so a transient failure or rotating domain pool does not drop
        previously seen domains. Upstream compilations stay unflagged.
        """
        return bool(source.get("retain", False))

    def _mx_fingerprinting_enabled(self) -> bool:
        """Whether MX fingerprinting is enabled.

        DNS fingerprinting piggybacks on ``--dns-verify`` by default because it
        needs the same MX/A lookups. It can be forced on or off with the
        ``mx_fingerprinting`` option.
        """
        setting = self.options.get("mx_fingerprinting")
        if setting is None:
            return bool(self.options.get("dns_verify"))
        return bool(setting)

    def _mx_fingerprinting_should_run(self) -> bool:
        """Whether this is a representative full run for fingerprint updates.

        Only ``--src`` subset runs are non-representative: they narrow the
        candidate set to a single source, so reconciling the fingerprint
        pseudo-source from them would spuriously retire everything else.

        ``--skip-src``/``--skip-scrape`` must NOT block fingerprinting: they
        are part of the stable production invocation, so every run has the
        same shape and cross-run reconcile comparisons stay consistent.
        Domains of skipped sources are also re-injected by their own source
        retention before the scan, which re-matches them while their MX
        fingerprint still resolves. Blocking on these flags permanently
        disables fingerprinting in production.
        """
        if not self._mx_fingerprinting_enabled():
            return False
        if self.options.get("src_filter"):
            return False
        return True

    def _load_mx_fingerprints(self) -> Tuple[MXFingerprint, ...]:
        """Load and compile disposable-mail-hosts fingerprint data."""
        try:
            fingerprint_file = self.options.get("mx_fingerprint_file")
            if fingerprint_file:
                data = fetch_file_source(str(fingerprint_file), ignore_not_exists=False)
            else:
                data = fetch_http_source(DISPOSABLE_MAIL_HOSTS_URL, {}, 5, max_retry=int(self.options.get("max_retry", 1)))
            raw = json.loads(data.decode("utf-8"))
            if not isinstance(raw, dict):
                logging.warning("MX fingerprint data is not a JSON object")
                return ()
            return compile_mx_fingerprints(raw)
        except Exception as err:
            logging.warning("Failed to load MX fingerprint data: %s", err)
            return ()

    def _record_mx_fingerprint_history(self, matched_domains: Set[str]) -> None:
        """Reconcile the fingerprint pseudo-source in the retention database."""
        if not self.retention_days:
            return
        path = os.path.join(os.path.dirname(self.out_file) or ".", "history.duckdb")
        with DomainHistory(path, self.retention_days) as history:
            history.reconcile({DISPOSABLE_MAIL_HOSTS_URL: matched_domains})

    def _apply_mx_fingerprinting(self) -> None:
        """Attribute final candidate domains to disposable MX backends.

        Matches are written to the source map and reconciled as a retained
        pseudo-source. Because retained domains are scanned again in later
        runs, coverage persists only while the provider fingerprint still
        resolves - rotation no longer depends on upstream list membership.
        """
        self.mx_fingerprint_matches = {}
        if not self._mx_fingerprinting_should_run():
            return

        fingerprints = self._load_mx_fingerprints()
        if not fingerprints:
            return

        nameservers, dnsport, dns_timeout = self._get_dns_options()
        dns_threads = self.options.get("dns_threads", 1)
        if not isinstance(dns_threads, int) or dns_threads < 1:
            dns_threads = 1

        matches: Dict[str, Set[str]] = {}
        candidates = sorted(self.domains)
        if candidates:
            with concurrent.futures.ThreadPoolExecutor(max_workers=dns_threads) as executor:
                futures = [executor.submit(fetch_mx_endpoints, domain, nameservers, dnsport, dns_timeout) for domain in candidates]
                for future in concurrent.futures.as_completed(futures):
                    try:
                        domain, endpoints = future.result()
                    except Exception as err:  # nosec B112 - fingerprinting must not abort generation
                        logging.debug("MX fingerprint lookup failed: %s", err)
                        continue
                    providers = match_mx_fingerprints(endpoints, fingerprints)
                    if providers:
                        matches[domain] = providers

        matched_domains = set(matches)
        self.mx_fingerprint_matches = matches
        self.domain_seen[DISPOSABLE_MAIL_HOSTS_URL] = matched_domains
        for domain, providers in matches.items():
            for provider in providers:
                source_url = fingerprint_source_url(provider)
                provider_domains = cast(Set[str], self.source_map.setdefault(source_url, set()))
                provider_domains.add(domain)
        self._record_mx_fingerprint_history(matched_domains)
        logging.info("MX fingerprinting matched %s domain(s)", len(matched_domains))

    def _apply_retention(self) -> None:
        """Reconcile this run into the history DB and merge retained domains.

        Every successfully fetched source reconciles its domain set into
        ``history.duckdb`` (first_seen/last_seen/retired_at per source+domain).
        Domains of ``retain``-flagged sources - and of sources no longer
        configured at all - are merged back while inside the retention window,
        so rotating pools and transient failures never drop coverage. Merging
        happens before whitelisting so the whitelist still applies.
        """
        if not self.retention_days:
            return

        path = os.path.join(os.path.dirname(self.out_file) or ".", "history.duckdb")
        retain_srcs = {str(s["src"]) for s in self.sources if self._source_retains(s)}
        configured_srcs = {str(s["src"]) for s in self.sources}
        if self._mx_fingerprinting_should_run():
            retain_srcs.add(DISPOSABLE_MAIL_HOSTS_URL)
            configured_srcs.add(DISPOSABLE_MAIL_HOSTS_URL)
        with DomainHistory(path, self.retention_days) as history:
            history.reconcile(self.domain_seen)
            injectable = history.injectable_domains(retain_srcs, configured_srcs)

        retained = 0
        for host in injectable:
            if host not in self.domains and self.check_valid_domains(host):
                self.domains.add(host)
                self.legacy_domains.add(host)
                retained += 1
                try:
                    self.sha1.add(hashlib.sha1(host.encode("idna")).hexdigest())  # nosec B324 - SHA1 used for domain hashing, not security
                except Exception:  # nosec B110 - Intentional fallback for encoding errors
                    pass
        if retained:
            logging.info("Retained %s domain(s) from history", retained)

    def check_valid_domains(self, host: str) -> bool:
        """Check if the given host is a valid domain name.

        Args:
            host: The host to check.

        Returns:
            True if valid domain, False otherwise.
        """
        try:
            if not DOMAIN_RE.match(host):
                return False

            t = tldextract.extract(host)
            return t.domain != "" and t.suffix != ""
        except Exception:  # nosec B110 - Intentional fallback for domain validation
            pass

        return False

    def list_sources(self) -> None:
        """List all available sources."""
        for source in self.sources:
            logging.info("Source %12s: %s", source.get("type"), source.get("src"))

    def add_greylist(self) -> None:
        """Add greylist to domains + sha1."""
        self.domains.update(self.grey)
        for host in self.grey:
            try:
                self.sha1.add(hashlib.sha1(host.encode("idna")).hexdigest())  # nosec B324 - SHA1 used for domain hashing, not security
            except Exception:  # nosec B110 - Intentional fallback for encoding errors
                pass
        self.source_map["greylist"] = self.grey

    def _should_skip_source(self, source: Dict[str, Any]) -> bool:
        """Check if a source should be skipped based on filter/skip options."""
        skip_src_list = self.options.get("skip_src", [])
        if not isinstance(skip_src_list, list):
            skip_src_list = []
        return (
            source["src"] not in ("whitelist_file", "greylist_file")
            and self.options.get("src_filter") is not None
            and source["src"] != self.options.get("src_filter")
        ) or source["src"] in skip_src_list

    def _fetch_sources(self) -> None:
        """Fetch and process data from all configured sources."""
        for source in self.sources:
            if self._should_skip_source(source):
                continue

            try:
                if not self.process(source) and self.options.get("debug"):
                    raise RuntimeError(f"No result for {source}")
            except Exception as err:
                logging.exception(err)
                raise err

    def _get_dns_options(self) -> Tuple[Optional[List[str]], Optional[int], int]:
        """Extract and validate DNS options."""
        nameservers = self.options.get("nameservers")
        if not isinstance(nameservers, list):
            nameservers = None
        dnsport = self.options.get("dnsport")
        if not isinstance(dnsport, int):
            dnsport = None
        dns_timeout_val = self.options.get("dns_timeout", 20)
        if isinstance(dns_timeout_val, bool) or not isinstance(dns_timeout_val, (int, float)):
            dns_timeout_val = 20
        return nameservers, dnsport, int(dns_timeout_val)

    def _apply_whitelist(self) -> None:
        """Remove whitelisted domains and verify DNS if enabled."""
        skip = self.skip.copy()
        if not self.options.get("strict"):
            skip.update(self.grey)
        else:
            skip -= self.grey & self.maintained_whitelist

        nameservers, dnsport, dns_timeout = self._get_dns_options()

        for domain in skip:
            self.domains.discard(domain)
            self.sha1.discard(hashlib.sha1(domain.encode("idna")).hexdigest())  # nosec B324

            if self.options.get("dns_verify") and domain not in ("example.com", "example.org", "example.net") and domain not in self.maintained_whitelist:
                r = fetch_MX(domain, nameservers, dnsport, dns_timeout)
                if not r or not r[1]:
                    logging.warning("Skipped domain %s does not resolve!", domain)

    def _verify_mx_records(self) -> None:
        """Verify MX records for all domains using thread pool."""
        self.no_mx = []
        if not self.options.get("dns_verify"):
            return

        nameservers, dnsport, dns_timeout = self._get_dns_options()
        dns_threads = self.options.get("dns_threads", 1)
        if not isinstance(dns_threads, int):
            dns_threads = 1

        with concurrent.futures.ThreadPoolExecutor(max_workers=dns_threads) as executor:
            futures = [executor.submit(fetch_MX, domain, nameservers, dnsport, dns_timeout) for domain in self.domains]
            for future in concurrent.futures.as_completed(futures):
                (domain, valid) = future.result()
                if not valid:
                    self.no_mx.append(domain)

    def _log_generation_results(self) -> bool:
        """Log results and return whether changes were detected."""
        if not self.options.get("verbose"):
            return True

        if not self.old_domains:
            self.read_files()

        added = list(filter(lambda domain: domain not in self.old_domains, self.domains))
        removed = list(filter(lambda domain: domain not in self.domains, self.old_domains))
        added_sha1 = list(filter(lambda sha_str: sha_str not in self.old_sha1, self.sha1))
        removed_sha1 = list(filter(lambda sha_str: sha_str not in self.sha1, self.old_sha1))

        logging.info("Fetched %s domains and %s hashes", len(self.domains), len(self.sha1))
        if self.options.get("dns_verify"):
            logging.info(" - %s domain(s) have no MX", len(self.no_mx))
            if self.options.get("list_no_mx"):
                logging.info("No MX: %s", self.no_mx)
        logging.info(" - %s domain(s) added", len(added))
        logging.info(" - %s domain(s) removed", len(removed))
        logging.info(" - %s hash(es) added", len(added_sha1))
        logging.info(" - %s hash(es) removed", len(removed_sha1))

        # Stop if nothing has changed
        if len(added) == len(removed) == len(added_sha1) == len(removed_sha1) == 0:
            return False

        if self.options.get("src_filter"):
            logging.info("Fetched: %s", self.domains)
        return True

    def _enforce_max_delta(self) -> None:
        """Abort the run when too many domains would be removed.

        A mass removal usually indicates a source outage or broken fetch rather
        than legitimate upstream churn. Raises before any output is written so
        callers (update.sh) keep the previous list.
        """
        if not self.max_delta_ratio:
            return
        if self.options.get("src_filter") or self.options.get("file"):
            return  # partial runs are not representative
        if not self.old_domains:
            self.read_files()
        if not self.old_domains:
            return  # first run

        removed = self.old_domains - self.domains
        min_abs_change = 50
        if len(removed) > min_abs_change and len(removed) / len(self.old_domains) > self.max_delta_ratio:
            raise DeltaCheckError(
                f"Delta check failed: {len(removed)} of {len(self.old_domains)} domains would be removed "
                f"(> {self.max_delta_ratio:.0%}). Refusing to write output."
            )

    def generate(self) -> bool:
        """Fetch all data and generate lists.

        Returns:
            True if data was fetched and there are changes, False otherwise.
        """
        self._fetch_sources()
        self._apply_retention()
        self._apply_whitelist()
        self._apply_mx_fingerprinting()
        self._verify_mx_records()
        changed = self._log_generation_results()
        self._enforce_max_delta()
        return changed

    def write_forwarding_files(self) -> None:
        """Write domains_forwarding.txt/.json - disposable domains plus
        forwarding/alias services (the pre-2025-10 strict semantics).

        The .txt is a plain domain list; the .json carries per-domain
        metadata (service name, type, verification) for forwarding hosts
        and the contributing sources for disposable domains.
        """
        combined = sorted(self.domains | self.forwarding)
        out_dir = os.path.dirname(self.out_file) or "."
        with open(os.path.join(out_dir, "domains_forwarding.txt"), "w") as ff:
            ff.write("\n".join(combined))

        src_by_domain: Dict[str, List[str]] = {}
        for src_url, src_domains in self.source_map.items():
            for domain in src_domains:
                src_by_domain.setdefault(domain, []).append(src_url)

        meta: Dict[str, dict] = {}
        for domain in combined:
            if domain in self.forwarding_meta:
                meta[domain] = self.forwarding_meta[domain]
            else:
                meta[domain] = {"type": "disposable", "src": sorted(src_by_domain.get(domain, []))}
        with open(os.path.join(out_dir, "domains_forwarding.json"), "w") as ff:
            ff.write(json.dumps(meta, indent=1, sort_keys=True))

    def write_to_file(self) -> None:
        """Write new list to file(s)."""
        domains = sorted(self.domains)
        with open(f"{self.out_file}.txt", "w") as ff:
            ff.write("\n".join(domains))

        with open(f"{self.out_file}.json", "w") as ff:
            ff.write(json.dumps(domains))

        if self.options.get("source_map"):
            with open(f"{self.out_file}_source_map.txt", "w") as ff:
                for src_url, source_map_domains in sorted(self.source_map.items()):
                    ff.write(f"{src_url}:" + ("\n%s:" % src_url).join(sorted(source_map_domains)) + "\n")

        if self.no_mx:
            domains_with_mx = set(self.domains)
            for domain in self.no_mx:
                domains_with_mx.discard(domain)

            domains = sorted(domains_with_mx)
            with open(f"{self.out_file}_mx.txt", "w") as ff:
                ff.write("\n".join(domains))

            with open(f"{self.out_file}_mx.json", "w") as ff:
                ff.write(json.dumps(domains))

        # Write new hash list to file(s)
        domains_sha1 = sorted(self.sha1)
        with open(f"{self.out_file}_sha1.txt", "w") as ff:
            ff.write("\n".join(domains_sha1))

        with open(f"{self.out_file}_sha1.json", "w") as ff:
            ff.write(json.dumps(domains_sha1))
