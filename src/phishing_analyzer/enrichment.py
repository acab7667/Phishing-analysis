"""Threat Intelligence & DNS/RDAP IOC Enrichment Module.

Zero-dependency enrichment supporting:
- Keyless live checks: DNS-over-HTTPS (A, MX, SPF, DMARC) and RDAP domain age.
- Optional API-key checks (via environment variables):
  * VT_API_KEY        -> VirusTotal API v3 (file hash, domain, IP)
  * ABUSEIPDB_API_KEY -> AbuseIPDB API v2 (IP reputation & abuse score)
- SOC Pivot Links (VirusTotal, URLScan.io, AbuseIPDB, AlienVault OTX) for safe triage.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from .auth_checker import organizational_domain
from .ioc_extractor import IocCollection

RESERVED_DOC_DOMAINS = {
    "example.com", "example.org", "example.net", "localhost",
}
RESERVED_DOC_TLDS = {"example", "invalid", "test", "localhost", "local"}
RESERVED_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

HttpFetcher = Callable[[str, Dict[str, str], float], Optional[Dict[str, object]]]


def is_reserved_documentation_domain(domain: str) -> bool:
    """Return True if domain belongs to RFC 2606 documentation/reserved spaces."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return True
    if clean in RESERVED_DOC_DOMAINS:
        return True
    tld = clean.rsplit(".", 1)[-1]
    return tld in RESERVED_DOC_TLDS


def is_reserved_documentation_ip(ip_str: str) -> bool:
    """Return True if IP belongs to RFC 5737 documentation or non-routable spaces."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        return True
    return any(ip_obj in net for net in RESERVED_DOC_NETWORKS)


def _default_http_get_json(url: str, headers: Dict[str, str], timeout: float = 5.0) -> Optional[Dict[str, object]]:
    req_headers = {"User-Agent": "Phishing-Analysis-Toolkit/1.0", "Accept": "application/json"}
    req_headers.update(headers)
    req = Request(url, headers=req_headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def build_pivot_links(iocs: IocCollection) -> Dict[str, List[Dict[str, object]]]:
    """Generate safe SOC pivot URLs pointing to external TI portals (never live phish sites)."""
    domain_pivots = []
    for dom in iocs.domains:
        q = quote(dom, safe="")
        domain_pivots.append({
            "indicator": dom,
            "virustotal": f"https://www.virustotal.com/gui/domain/{q}",
            "urlscan": f"https://urlscan.io/search/#domain:{q}",
            "otx": f"https://otx.alienvault.com/indicator/domain/{q}",
        })

    ip_pivots = []
    for ip in iocs.ips:
        q = quote(ip, safe="")
        ip_pivots.append({
            "indicator": ip,
            "virustotal": f"https://www.virustotal.com/gui/ip-address/{q}",
            "abuseipdb": f"https://www.abuseipdb.com/check/{q}",
            "otx": f"https://otx.alienvault.com/indicator/ip/{q}",
        })

    hash_pivots = []
    for att in iocs.attachment_hashes:
        sha = att.get("sha256", "")
        if sha:
            q = quote(sha, safe="")
            hash_pivots.append({
                "filename": att.get("filename", ""),
                "sha256": sha,
                "virustotal": f"https://www.virustotal.com/gui/file/{q}",
                "otx": f"https://otx.alienvault.com/indicator/file/{q}",
            })

    return {
        "domains": domain_pivots,
        "ips": ip_pivots,
        "hashes": hash_pivots,
    }


def _doh_query(domain: str, rr_type: str, fetcher: HttpFetcher, timeout: float) -> List[str]:
    url = f"https://dns.google/resolve?{urlencode({'name': domain, 'type': rr_type})}"
    data = fetcher(url, {}, timeout)
    if not data or not isinstance(data.get("Answer"), list):
        return []
    answers: List[str] = []
    for ans in data["Answer"]:
        val = str(ans.get("data", "")).strip().strip('"')
        if val:
            answers.append(val)
    return answers


def is_excluded_internal_domain(domain: str, excluded_domains: Optional[List[str]] = None) -> bool:
    """Return True if domain matches any analyst-configured confidential internal domain."""
    if not excluded_domains:
        return False
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return False
    for raw in excluded_domains:
        ex = (raw or "").strip().lower().lstrip("*.").rstrip(".")
        if ex and (clean == ex or clean.endswith(f".{ex}")):
            return True
    return False


def enrich_domain_dns_and_rdap(
    domain: str,
    fetcher: HttpFetcher = _default_http_get_json,
    timeout: float = 5.0,
    excluded_domains: Optional[List[str]] = None,
) -> Dict[str, object]:
    """Perform live DoH (A, MX, SPF, DMARC) and RDAP domain age enrichment."""
    org = organizational_domain(domain)
    if is_excluded_internal_domain(domain, excluded_domains):
        return {
            "domain": domain,
            "org_domain": org,
            "status": "excluded_internal",
            "note": "Confidential internal domain excluded — blocked from external DNS/RDAP/TI lookup.",
            "a_records": [],
            "mx_records": [],
            "spf_record": "",
            "dmarc_record": "",
            "registration_date": None,
            "domain_age_days": None,
            "newly_registered": False,
        }
    if is_reserved_documentation_domain(domain):
        return {
            "domain": domain,
            "org_domain": org,
            "status": "reserved_documentation",
            "note": "RFC 2606 synthetic documentation domain — live DNS/RDAP lookup skipped.",
            "a_records": [],
            "mx_records": [],
            "spf_record": "",
            "dmarc_record": "",
            "registration_date": None,
            "domain_age_days": None,
            "newly_registered": False,
        }

    a_records = _doh_query(domain, "A", fetcher, timeout)
    mx_records = _doh_query(org, "MX", fetcher, timeout)
    txt_records = _doh_query(org, "TXT", fetcher, timeout)
    dmarc_records = _doh_query(f"_dmarc.{org}", "TXT", fetcher, timeout)

    spf_record = next((r for r in txt_records if "v=spf1" in r.lower()), "")
    dmarc_record = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), "")

    reg_date: Optional[str] = None
    age_days: Optional[int] = None
    newly_registered = False

    rdap = fetcher(f"https://rdap.org/domain/{quote(org, safe='')}", {}, timeout)
    if rdap and isinstance(rdap.get("events"), list):
        for event in rdap["events"]:
            if str(event.get("eventAction", "")).lower() in {"registration", "registered"}:
                raw_date = str(event.get("eventDate", "")).strip()
                if raw_date:
                    reg_date = raw_date
                    try:
                        parsed_dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                        now = datetime.now(timezone.utc)
                        age_days = max(0, (now - parsed_dt).days)
                        newly_registered = age_days <= 30
                    except ValueError:
                        pass
                break

    return {
        "domain": domain,
        "org_domain": org,
        "status": "enriched",
        "a_records": a_records[:5],
        "mx_records": mx_records[:5],
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
        "registration_date": reg_date,
        "domain_age_days": age_days,
        "newly_registered": newly_registered,
    }


def enrich_virustotal(
    indicator_type: str,
    value: str,
    api_key: str,
    fetcher: HttpFetcher = _default_http_get_json,
    timeout: float = 6.0,
) -> Optional[Dict[str, object]]:
    """Query VirusTotal API v3 for a domain, IP address, or file SHA-256 hash."""
    endpoint_map = {
        "domain": f"https://www.virustotal.com/api/v3/domains/{quote(value, safe='')}",
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{quote(value, safe='')}",
        "file": f"https://www.virustotal.com/api/v3/files/{quote(value, safe='')}",
    }
    url = endpoint_map.get(indicator_type)
    if not url or not api_key:
        return None
    payload = fetcher(url, {"x-apikey": api_key}, timeout)
    if not payload:
        return None
    attrs = (payload.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "provider": "VirusTotal",
        "type": indicator_type,
        "indicator": value,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "reputation": attrs.get("reputation"),
    }


def enrich_abuseipdb(
    ip_addr: str,
    api_key: str,
    fetcher: HttpFetcher = _default_http_get_json,
    timeout: float = 6.0,
) -> Optional[Dict[str, object]]:
    """Query AbuseIPDB API v2 for IP abuse confidence score and metadata."""
    if not api_key or is_reserved_documentation_ip(ip_addr):
        return None
    url = f"https://api.abuseipdb.com/api/v2/check?{urlencode({'ipAddress': ip_addr, 'maxAgeInDays': 90})}"
    payload = fetcher(url, {"Key": api_key, "Accept": "application/json"}, timeout)
    if not payload or not isinstance(payload.get("data"), dict):
        return None
    data = payload["data"]
    return {
        "provider": "AbuseIPDB",
        "ip": ip_addr,
        "abuse_confidence_score": int(data.get("abuseConfidenceScore", 0)),
        "total_reports": int(data.get("totalReports", 0)),
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
    }


@dataclass
class EnrichmentReport:
    """Aggregated Threat Intelligence enrichment results and risk delta."""

    enabled: bool
    engines_active: List[str] = field(default_factory=list)
    domains: List[Dict[str, object]] = field(default_factory=list)
    virustotal: List[Dict[str, object]] = field(default_factory=list)
    abuseipdb: List[Dict[str, object]] = field(default_factory=list)
    pivot_links: Dict[str, List[Dict[str, object]]] = field(default_factory=dict)
    additional_findings: List[Dict[str, object]] = field(default_factory=list)
    risk_boost: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "enabled": self.enabled,
            "engines_active": self.engines_active,
            "domains": self.domains,
            "virustotal": self.virustotal,
            "abuseipdb": self.abuseipdb,
            "pivot_links": self.pivot_links,
            "additional_findings": self.additional_findings,
            "risk_boost": self.risk_boost,
        }


def enrich_iocs(
    iocs: IocCollection,
    enable_live: bool = False,
    vt_api_key: Optional[str] = None,
    abuseipdb_api_key: Optional[str] = None,
    fetcher: HttpFetcher = _default_http_get_json,
    timeout: float = 5.0,
    excluded_domains: Optional[List[str]] = None,
) -> EnrichmentReport:
    """Enrich extracted IOCs with DNS/RDAP and optional VirusTotal/AbuseIPDB intelligence."""
    pivots = build_pivot_links(iocs)
    if not enable_live:
        return EnrichmentReport(
            enabled=False,
            engines_active=["SOC Pivot Links"],
            pivot_links=pivots,
        )

    vt_key = vt_api_key if vt_api_key is not None else os.environ.get("VT_API_KEY", "").strip()
    abuse_key = abuseipdb_api_key if abuseipdb_api_key is not None else os.environ.get("ABUSEIPDB_API_KEY", "").strip()

    engines = ["DNS-over-HTTPS", "RDAP Domain Age", "SOC Pivot Links"]
    if vt_key:
        engines.append("VirusTotal v3")
    if abuse_key:
        engines.append("AbuseIPDB v2")

    domain_results: List[Dict[str, object]] = []
    vt_results: List[Dict[str, object]] = []
    abuse_results: List[Dict[str, object]] = []
    findings: List[Dict[str, object]] = []
    risk_boost = 0

    # Cap lookups per email to stay polite and responsive
    for dom in iocs.domains[:6]:
        res = enrich_domain_dns_and_rdap(
            dom,
            fetcher=fetcher,
            timeout=timeout,
            excluded_domains=excluded_domains,
        )
        domain_results.append(res)
        if res.get("status") == "excluded_internal":
            continue
        if res.get("status") == "enriched":
            if res.get("newly_registered"):
                findings.append({
                    "rule_id": "ENRICH_NEWLY_REGISTERED_DOMAIN",
                    "category": "Threat Intel",
                    "severity": "high",
                    "weight": 20,
                    "description": f"Domain '{dom}' was newly registered ({res.get('domain_age_days')} days old).",
                    "evidence": f"RDAP registration={res.get('registration_date')}",
                })
                risk_boost += 20
            if not res.get("dmarc_record"):
                findings.append({
                    "rule_id": "ENRICH_MISSING_DMARC_DNS",
                    "category": "Threat Intel",
                    "severity": "low",
                    "weight": 5,
                    "description": f"No live DMARC DNS policy published for '{res.get('org_domain')}'.",
                    "evidence": f"_dmarc.{res.get('org_domain')} TXT not found",
                })
                risk_boost += 5

        if vt_key and not is_reserved_documentation_domain(dom):
            vt_dom = enrich_virustotal("domain", dom, vt_key, fetcher=fetcher, timeout=timeout)
            if vt_dom:
                vt_results.append(vt_dom)
                if vt_dom["malicious"] > 0:
                    findings.append({
                        "rule_id": "ENRICH_VT_MALICIOUS_DOMAIN",
                        "category": "Threat Intel",
                        "severity": "critical",
                        "weight": 30,
                        "description": f"VirusTotal flagged domain '{dom}' as malicious ({vt_dom['malicious']} engines).",
                        "evidence": f"malicious={vt_dom['malicious']}, suspicious={vt_dom['suspicious']}",
                    })
                    risk_boost += 30

    for ip in iocs.ips[:5]:
        if is_reserved_documentation_ip(ip):
            continue
        if abuse_key:
            abuse = enrich_abuseipdb(ip, abuse_key, fetcher=fetcher, timeout=timeout)
            if abuse:
                abuse_results.append(abuse)
                if abuse["abuse_confidence_score"] >= 50:
                    findings.append({
                        "rule_id": "ENRICH_ABUSEIPDB_HIGH_RISK",
                        "category": "Threat Intel",
                        "severity": "high",
                        "weight": 22,
                        "description": f"AbuseIPDB reports high abuse confidence ({abuse['abuse_confidence_score']}%) for {ip}.",
                        "evidence": f"reports={abuse['total_reports']}, isp={abuse.get('isp')}",
                    })
                    risk_boost += 22
        if vt_key:
            vt_ip = enrich_virustotal("ip", ip, vt_key, fetcher=fetcher, timeout=timeout)
            if vt_ip:
                vt_results.append(vt_ip)
                if vt_ip["malicious"] > 0:
                    findings.append({
                        "rule_id": "ENRICH_VT_MALICIOUS_IP",
                        "category": "Threat Intel",
                        "severity": "high",
                        "weight": 25,
                        "description": f"VirusTotal flagged IP {ip} as malicious ({vt_ip['malicious']} engines).",
                        "evidence": f"malicious={vt_ip['malicious']}",
                    })
                    risk_boost += 25

    if vt_key:
        for att in iocs.attachment_hashes[:4]:
            sha = att.get("sha256", "")
            if not sha:
                continue
            vt_file = enrich_virustotal("file", sha, vt_key, fetcher=fetcher, timeout=timeout)
            if vt_file:
                vt_results.append(vt_file)
                if vt_file["malicious"] > 0:
                    findings.append({
                        "rule_id": "ENRICH_VT_MALICIOUS_FILE",
                        "category": "Threat Intel",
                        "severity": "critical",
                        "weight": 35,
                        "description": f"VirusTotal flagged attachment '{att.get('filename')}' as malicious ({vt_file['malicious']} engines).",
                        "evidence": f"sha256={sha[:16]}..., malicious={vt_file['malicious']}",
                    })
                    risk_boost += 35

    return EnrichmentReport(
        enabled=True,
        engines_active=engines,
        domains=domain_results,
        virustotal=vt_results,
        abuseipdb=abuse_results,
        pivot_links=pivots,
        additional_findings=findings,
        risk_boost=min(40, risk_boost),
    )
