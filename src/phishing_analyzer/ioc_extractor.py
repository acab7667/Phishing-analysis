"""IOC extraction, URL inspection, and SOC-safe defanging utilities."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set
from urllib.parse import urlparse

from .auth_checker import organizational_domain
from .parser import ParsedEmail

URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rb.gy", "cutt.ly", "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "work", "support", "buzz", "monster", "cam",
}

CREDENTIAL_URL_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "password", "passwd", "confirm", "banking",
    "wallet", "webmail", "sso", "oauth", "billing", "invoice", "auth",
}


def defang_url(url: str) -> str:
    """Defang a URL so it cannot be accidentally clicked in SOC reports."""
    defanged = re.sub(r"^https://", "hxxps[:]//", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp[:]//", defanged, flags=re.IGNORECASE)
    parsed = urlparse(url)
    host = parsed.netloc
    if host:
        defanged = defanged.replace(host, host.replace(".", "[.]"), 1)
    return defanged


def defang_domain(domain: str) -> str:
    """Defang a domain name (e.g., evil.example -> evil[.]example)."""
    return domain.replace(".", "[.]")


def defang_ip(ip_addr: str) -> str:
    """Defang an IPv4 address (e.g., 198.51.100.42 -> 198[.]51[.]100[.]42)."""
    return ip_addr.replace(".", "[.]")


def defang_email(address: str) -> str:
    """Defang an email address for safe sharing."""
    return address.replace("@", "[@]").replace(".", "[.]")


@dataclass
class UrlIndicator:
    """Structured analysis for an extracted URL."""

    url: str
    defanged: str
    domain: str
    scheme: str
    flags: List[str] = field(default_factory=list)
    anchor_text: str = ""
    anchor_mismatch: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "url": self.url,
            "defanged": self.defanged,
            "domain": self.domain,
            "scheme": self.scheme,
            "flags": self.flags,
            "anchor_text": self.anchor_text,
            "anchor_mismatch": self.anchor_mismatch,
        }


@dataclass
class IocCollection:
    """All Indicators of Compromise extracted from an email."""

    urls: List[UrlIndicator] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    defanged_domains: List[str] = field(default_factory=list)
    ips: List[str] = field(default_factory=list)
    defanged_ips: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    defanged_emails: List[str] = field(default_factory=list)
    attachment_hashes: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "urls": [u.to_dict() for u in self.urls],
            "domains": self.domains,
            "defanged_domains": self.defanged_domains,
            "ips": self.ips,
            "defanged_ips": self.defanged_ips,
            "emails": self.emails,
            "defanged_emails": self.defanged_emails,
            "attachment_hashes": self.attachment_hashes,
        }


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_non_local_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local)
    except ValueError:
        return False


def _inspect_url(url: str, anchor_text: str = "") -> UrlIndicator:
    clean_url = url.rstrip(".,;:!?)'\"")
    parsed = urlparse(clean_url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    flags: List[str] = []

    if _is_ip_host(host):
        flags.append("ip_literal_url")
    if host in URL_SHORTENERS or organizational_domain(host) in URL_SHORTENERS:
        flags.append("url_shortener")
    if "xn--" in host:
        flags.append("punycode_homoglyph")
    if "@" in parsed.netloc:
        flags.append("userinfo_redirect_trick")

    if host and not _is_ip_host(host):
        labels = [lbl for lbl in host.split(".") if lbl]
        if labels and labels[-1] in SUSPICIOUS_TLDS:
            flags.append(f"suspicious_tld:.{labels[-1]}")
        if len(labels) >= 4:
            flags.append("excessive_subdomains")

    lower_full = clean_url.lower()
    matched_kw = [kw for kw in CREDENTIAL_URL_KEYWORDS if kw in lower_full]
    if matched_kw:
        flags.append("credential_lure_keywords")
        if scheme == "http":
            flags.append("insecure_http_credential_link")

    anchor_mismatch = False
    if anchor_text:
        anchor_url_match = URL_RE.search(anchor_text)
        if anchor_url_match:
            anchor_host = (urlparse(anchor_url_match.group(0)).hostname or "").lower()
            if anchor_host and host and organizational_domain(anchor_host) != organizational_domain(host):
                anchor_mismatch = True
                flags.append("anchor_href_domain_mismatch")

    return UrlIndicator(
        url=clean_url,
        defanged=defang_url(clean_url),
        domain=host,
        scheme=scheme,
        flags=flags,
        anchor_text=anchor_text,
        anchor_mismatch=anchor_mismatch,
    )


def extract_iocs(parsed: ParsedEmail) -> IocCollection:
    """Extract and defang URLs, domains, IPs, emails, and attachment hashes."""
    url_map: Dict[str, UrlIndicator] = {}

    for href, anchor_text in parsed.html_links:
        if href.lower().startswith(("http://", "https://")):
            indicator = _inspect_url(href, anchor_text=anchor_text)
            existing = url_map.get(indicator.url)
            if existing is None or (indicator.anchor_mismatch and not existing.anchor_mismatch):
                url_map[indicator.url] = indicator

    for source_text in (parsed.text_body, parsed.html_body):
        for raw_url in URL_RE.findall(source_text or ""):
            cleaned = raw_url.rstrip(".,;:!?)'\"")
            if cleaned not in url_map:
                url_map[cleaned] = _inspect_url(cleaned)

    domains: Set[str] = set()
    for indicator in url_map.values():
        if indicator.domain and not _is_ip_host(indicator.domain):
            domains.add(indicator.domain)

    emails: Set[str] = set()
    for addr in (parsed.sender_address, parsed.reply_to_address, parsed.return_path_address):
        if addr:
            emails.add(addr.lower())
    for found in EMAIL_RE.findall(parsed.combined_text):
        emails.add(found.lower())
    for addr in emails:
        if "@" in addr:
            domains.add(addr.rsplit("@", 1)[1].lower())

    ips: Set[str] = set()
    ip_sources = [parsed.x_originating_ip, *parsed.received_headers, parsed.combined_text]
    for source in ip_sources:
        for ip_match in IPV4_RE.findall(source or ""):
            if _is_non_local_ip(ip_match):
                ips.add(ip_match)

    sorted_domains = sorted(domains)
    sorted_ips = sorted(ips)
    sorted_emails = sorted(emails)
    attachment_hashes = [
        {
            "filename": att.filename,
            "sha256": att.sha256,
            "md5": att.md5,
        }
        for att in parsed.attachments
    ]

    return IocCollection(
        urls=list(url_map.values()),
        domains=sorted_domains,
        defanged_domains=[defang_domain(d) for d in sorted_domains],
        ips=sorted_ips,
        defanged_ips=[defang_ip(ip) for ip in sorted_ips],
        emails=sorted_emails,
        defanged_emails=[defang_email(e) for e in sorted_emails],
        attachment_hashes=attachment_hashes,
    )
