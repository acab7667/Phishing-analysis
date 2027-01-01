"""Email header authentication (SPF, DKIM, DMARC) and sender alignment analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from .parser import ParsedEmail

MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "com.au", "net.au", "org.au", "gov.au",
    "com.sg", "gov.sg", "edu.sg",
    "co.jp", "co.id", "com.br",
}

IMPERSONATED_BRAND_KEYWORDS = {
    "microsoft", "office 365", "office365", "paypal", "apple", "google",
    "amazon", "netflix", "dhl", "fedex", "maybank", "cimb", "rhb",
    "public bank", "hong leong", "lhdn", "pos laju", "it helpdesk",
    "security team", "account security", "hr department", "payroll",
}

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
EMAIL_IN_TEXT_RE = re.compile(r"[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")


def extract_domain(address: str) -> str:
    """Extract lowercase domain from an email address."""
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(">")


def organizational_domain(domain: str) -> str:
    """Approximate the organizational (registrable) domain."""
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _parse_auth_mechanism(headers: List[str], mechanism: str) -> str:
    pattern = re.compile(
        rf"\b{mechanism}\s*=\s*(pass|fail|softfail|hardfail|neutral|none|temperror|permerror|bestguesspass)\b",
        re.IGNORECASE,
    )
    for header in headers:
        match = pattern.search(header)
        if match:
            return match.group(1).lower()
    return "none"


def _parse_received_spf(headers: List[str]) -> str:
    pattern = re.compile(
        r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
        re.IGNORECASE,
    )
    for header in headers:
        match = pattern.search(header)
        if match:
            return match.group(1).lower()
    return "none"


@dataclass
class AuthAnalysis:
    """Results of email authentication and header alignment checks."""

    spf: str
    dkim: str
    dmarc: str
    from_domain: str
    return_path_domain: str
    reply_to_domain: str
    return_path_aligned: bool
    reply_to_aligned: bool
    display_name_spoof: bool
    display_name_spoof_reason: str
    dkim_present: bool
    received_ips: List[str] = field(default_factory=list)
    hop_count: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
            "from_domain": self.from_domain,
            "return_path_domain": self.return_path_domain,
            "reply_to_domain": self.reply_to_domain,
            "return_path_aligned": self.return_path_aligned,
            "reply_to_aligned": self.reply_to_aligned,
            "display_name_spoof": self.display_name_spoof,
            "display_name_spoof_reason": self.display_name_spoof_reason,
            "dkim_present": self.dkim_present,
            "received_ips": self.received_ips,
            "hop_count": self.hop_count,
        }


def analyze_authentication(parsed: ParsedEmail) -> AuthAnalysis:
    """Analyze SPF, DKIM, DMARC, header alignment, and sender spoofing cues."""
    spf = _parse_auth_mechanism(parsed.authentication_results, "spf")
    if spf == "none" and parsed.received_spf:
        spf = _parse_received_spf(parsed.received_spf)

    dkim = _parse_auth_mechanism(parsed.authentication_results, "dkim")
    dmarc = _parse_auth_mechanism(parsed.authentication_results, "dmarc")

    from_domain = extract_domain(parsed.sender_address)
    return_path_domain = extract_domain(parsed.return_path_address)
    reply_to_domain = extract_domain(parsed.reply_to_address)

    from_org = organizational_domain(from_domain) if from_domain else ""
    rp_org = organizational_domain(return_path_domain) if return_path_domain else ""
    rt_org = organizational_domain(reply_to_domain) if reply_to_domain else ""

    return_path_aligned = True if not rp_org else (from_org == rp_org)
    reply_to_aligned = True if not rt_org else (from_org == rt_org)

    display_spoof = False
    display_reason = ""
    lower_display = parsed.sender_name.lower()

    if lower_display:
        embedded = EMAIL_IN_TEXT_RE.search(lower_display)
        if embedded:
            embedded_domain = organizational_domain(embedded.group(1))
            if from_org and embedded_domain != from_org:
                display_spoof = True
                display_reason = (
                    f"Display name contains email domain '{embedded_domain}' "
                    f"different from sender domain '{from_org}'."
                )

        if not display_spoof:
            for keyword in IMPERSONATED_BRAND_KEYWORDS:
                brand_token = keyword.replace(" ", "")
                if keyword in lower_display and from_org and brand_token not in from_org.replace("-", ""):
                    # Only flag brand impersonation when domain does not match brand
                    # and sender authentication isn't fully passing or domain looks unrelated.
                    if spf != "pass" or dmarc != "pass" or not return_path_aligned or not reply_to_aligned:
                        display_spoof = True
                        display_reason = (
                            f"Display name references '{keyword}' but sender domain is '{from_domain}'."
                        )
                        break

    seen_ips: List[str] = []
    if parsed.x_originating_ip and IPV4_RE.fullmatch(parsed.x_originating_ip):
        seen_ips.append(parsed.x_originating_ip)
    for header in parsed.received_headers:
        for ip in IPV4_RE.findall(header):
            if ip not in seen_ips:
                seen_ips.append(ip)

    return AuthAnalysis(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        reply_to_domain=reply_to_domain,
        return_path_aligned=return_path_aligned,
        reply_to_aligned=reply_to_aligned,
        display_name_spoof=display_spoof,
        display_name_spoof_reason=display_reason,
        dkim_present=bool(parsed.dkim_signatures),
        received_ips=seen_ips,
        hop_count=len(parsed.received_headers),
    )
