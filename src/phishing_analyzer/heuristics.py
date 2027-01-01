"""Rule-based phishing heuristic scoring, MITRE ATT&CK mapping, and SOC guidance."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from .auth_checker import AuthAnalysis, organizational_domain
from .ioc_extractor import IocCollection
from .parser import ParsedEmail

HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".msi", ".pif", ".com", ".lnk",
    ".iso", ".img", ".dll", ".jar", ".chm",
}

MACRO_OR_ARCHIVE_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".gz", ".html", ".htm", ".svg",
}

SOCIAL_ENGINEERING_PATTERNS: List[Tuple[str, str, int, str]] = [
    (
        "urgency_pressure",
        r"\b(urgent|immediately|within\s+24\s+hours|within\s+\d+\s+hours|final\s+notice|act\s+now|suspended|locked|deactivat\w+|expire[sd]?|segera|akaun\s+anda\s+akan\s+disekat)\b",
        12,
        "Urgency or account-suspension pressure language detected.",
    ),
    (
        "credential_harvest_lure",
        r"\b(verify\s+your\s+account|confirm\s+your\s+identity|reset\s+your\s+password|update\s+your\s+credentials|log\s*in\s+to\s+verify|re-?activate\s+account|sahkan\s+akaun|kata\s+laluan)\b",
        15,
        "Credential-verification or password-reset lure language detected.",
    ),
    (
        "financial_bec_lure",
        r"\b(wire\s+transfer|bank\s+details|updated\s+invoice|overdue\s+invoice|remittance|gift\s+card|payment\s+required|unusual\s+transaction|invois\s+tertunggak|pemindahan\s+wang)\b",
        10,
        "Financial, invoice, or Business Email Compromise (BEC) lure detected.",
    ),
    (
        "generic_salutation",
        r"\b(dear\s+customer|dear\s+user|dear\s+valued\s+member|dear\s+account\s+holder|pelanggan\s+yang\s+dihormati)\b",
        5,
        "Generic non-personalized greeting commonly seen in bulk phishing.",
    ),
]


@dataclass
class Finding:
    """Single explainable detection signal."""

    rule_id: str
    category: str
    severity: str
    weight: int
    description: str
    evidence: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "description": self.description,
            "evidence": self.evidence,
        }


@dataclass
class HeuristicResult:
    """Aggregated rule-based risk score, findings, and MITRE ATT&CK tags."""

    score: int
    findings: List[Finding] = field(default_factory=list)
    mitre_techniques: List[Dict[str, str]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "mitre_techniques": self.mitre_techniques,
            "recommendations": self.recommendations,
        }


def evaluate_heuristics(
    parsed: ParsedEmail,
    auth: AuthAnalysis,
    iocs: IocCollection,
) -> HeuristicResult:
    """Evaluate email headers, URLs, attachments, and body text with deterministic rules."""
    findings: List[Finding] = []
    mitre: Dict[str, Dict[str, str]] = {}
    recs: List[str] = []

    def add_finding(rule_id: str, category: str, severity: str, weight: int, desc: str, evidence: str = "") -> None:
        findings.append(
            Finding(
                rule_id=rule_id,
                category=category,
                severity=severity,
                weight=weight,
                description=desc,
                evidence=evidence,
            )
        )

    def add_mitre(tech_id: str, name: str, tactic: str) -> None:
        mitre[tech_id] = {"id": tech_id, "name": name, "tactic": tactic}

    # 1. Authentication checks
    if auth.spf in {"fail", "hardfail"}:
        add_finding("AUTH_SPF_FAIL", "Authentication", "high", 20, "SPF validation failed for sending server.", f"spf={auth.spf}")
        recs.append("Block or quarantine messages failing SPF and verify sending IP reputation.")
    elif auth.spf == "softfail":
        add_finding("AUTH_SPF_SOFTFAIL", "Authentication", "medium", 10, "SPF softfail indicates an unauthorized sending host.", "spf=softfail")

    if auth.dkim == "fail":
        add_finding("AUTH_DKIM_FAIL", "Authentication", "high", 15, "DKIM cryptographic signature verification failed.", "dkim=fail")
    elif auth.dkim == "none" and not auth.dkim_present:
        add_finding("AUTH_DKIM_MISSING", "Authentication", "low", 5, "No DKIM signature present on message.", "dkim=none")

    if auth.dmarc == "fail":
        add_finding("AUTH_DMARC_FAIL", "Authentication", "high", 20, "DMARC policy evaluation failed.", "dmarc=fail")
        recs.append("Enforce DMARC reject/quarantine policies on corporate email gateways.")

    if not auth.return_path_aligned:
        add_finding(
            "HDR_RETURN_PATH_MISMATCH",
            "Header Alignment",
            "medium",
            12,
            "Envelope Return-Path domain does not match From header domain.",
            f"From={auth.from_domain} vs Return-Path={auth.return_path_domain}",
        )

    if not auth.reply_to_aligned:
        add_finding(
            "HDR_REPLY_TO_MISMATCH",
            "Header Alignment",
            "high",
            15,
            "Reply-To domain differs from From header domain (common BEC/phishing redirect).",
            f"From={auth.from_domain} vs Reply-To={auth.reply_to_domain}",
        )
        add_mitre("T1566", "Phishing", "Initial Access")

    if auth.display_name_spoof:
        add_finding(
            "HDR_DISPLAY_NAME_SPOOF",
            "Impersonation",
            "high",
            18,
            "Display name impersonation detected.",
            auth.display_name_spoof_reason,
        )
        add_mitre("T1656", "Impersonation", "Defense Evasion")

    # 2. URL & Link indicators
    from_org = organizational_domain(auth.from_domain) if auth.from_domain else ""
    external_suspicious_links = 0
    seen_url_rules: Set[str] = set()

    for url_ind in iocs.urls:
        if url_ind.anchor_mismatch:
            add_finding(
                "URL_ANCHOR_MISMATCH",
                "Links",
                "critical",
                25,
                "HTML anchor text displays a different domain than the actual hyperlink target.",
                f"Text='{url_ind.anchor_text}' -> Target={url_ind.defanged}",
            )
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
            external_suspicious_links += 1

        if "ip_literal_url" in url_ind.flags:
            add_finding("URL_IP_LITERAL", "Links", "high", 20, "URL links directly to a raw IP address.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
            external_suspicious_links += 1

        if "punycode_homoglyph" in url_ind.flags:
            add_finding("URL_PUNYCODE", "Links", "high", 20, "URL uses Punycode (IDN) potentially mimicking a trusted brand.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
            external_suspicious_links += 1

        if "userinfo_redirect_trick" in url_ind.flags:
            add_finding("URL_AT_REDIRECT", "Links", "high", 18, "URL contains '@' userinfo trick to obscure true destination.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
            external_suspicious_links += 1

        if "url_shortener" in url_ind.flags and "URL_SHORTENER" not in seen_url_rules:
            seen_url_rules.add("URL_SHORTENER")
            add_finding("URL_SHORTENER", "Links", "medium", 10, "Shortened URL hides final destination.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")

        if any(f.startswith("suspicious_tld:") for f in url_ind.flags) and "URL_SUSP_TLD" not in seen_url_rules:
            seen_url_rules.add("URL_SUSP_TLD")
            add_finding("URL_SUSP_TLD", "Links", "medium", 12, "URL uses a TLD frequently abused in phishing campaigns.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")

        if "insecure_http_credential_link" in url_ind.flags and "URL_HTTP_CRED" not in seen_url_rules:
            seen_url_rules.add("URL_HTTP_CRED")
            add_finding("URL_HTTP_CRED", "Links", "high", 15, "Unencrypted HTTP URL contains credential-harvesting keywords.", url_ind.defanged)
            add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
        elif "credential_lure_keywords" in url_ind.flags:
            url_org = organizational_domain(url_ind.domain)
            if from_org and url_org and url_org != from_org and "URL_EXT_CRED" not in seen_url_rules:
                seen_url_rules.add("URL_EXT_CRED")
                add_finding(
                    "URL_EXT_CRED",
                    "Links",
                    "medium",
                    12,
                    "External URL contains login/verification keywords unrelated to sender domain.",
                    url_ind.defanged,
                )
                add_mitre("T1566.002", "Spearphishing Link", "Initial Access")
                external_suspicious_links += 1

    if external_suspicious_links > 0:
        recs.append("Block extracted phishing URLs/domains in web proxy, DNS sinkhole, and Secure Email Gateway.")

    # 3. Attachment indicators
    for att in parsed.attachments:
        if att.has_double_extension:
            add_finding(
                "ATT_DOUBLE_EXTENSION",
                "Attachments",
                "critical",
                35,
                "Attachment uses a deceptive double extension to disguise an executable or script.",
                f"{att.filename} (SHA-256: {att.sha256[:16]}...)",
            )
            add_mitre("T1566.001", "Spearphishing Attachment", "Initial Access")
            add_mitre("T1036.007", "Masquerading: Double File Extension", "Defense Evasion")
            recs.append(f"Quarantine attachment '{att.filename}' and hunt SHA-256 hash across EDR/SIEM.")
        elif att.extension in HIGH_RISK_EXTENSIONS:
            add_finding(
                "ATT_HIGH_RISK_EXT",
                "Attachments",
                "critical",
                30,
                f"High-risk executable or script attachment ({att.extension}) detected.",
                f"{att.filename} (SHA-256: {att.sha256[:16]}...)",
            )
            add_mitre("T1566.001", "Spearphishing Attachment", "Initial Access")
            add_mitre("T1204.002", "User Execution: Malicious File", "Execution")
            recs.append(f"Detonate '{att.filename}' only in an isolated sandbox and block hash in EDR.")
        elif att.extension in MACRO_OR_ARCHIVE_EXTENSIONS:
            add_finding(
                "ATT_MACRO_OR_ARCHIVE",
                "Attachments",
                "medium",
                16,
                f"Attachment type ({att.extension}) can carry macros, HTML smuggling, or nested payloads.",
                f"{att.filename} (SHA-256: {att.sha256[:16]}...)",
            )
            add_mitre("T1566.001", "Spearphishing Attachment", "Initial Access")
            recs.append(f"Inspect '{att.filename}' statically for macros/embedded links before allowing delivery.")

    # 4. Linguistic social-engineering cues
    combined = parsed.combined_text
    for rule_id, pattern, weight, desc in SOCIAL_ENGINEERING_PATTERNS:
        matches = re.findall(pattern, combined, flags=re.IGNORECASE)
        if matches:
            unique_samples = sorted({m.lower() if isinstance(m, str) else str(m) for m in matches})[:4]
            add_finding(
                f"TXT_{rule_id.upper()}",
                "Social Engineering",
                "medium" if weight >= 10 else "low",
                weight,
                desc,
                f"Matched phrases: {', '.join(unique_samples)}",
            )
            if rule_id == "credential_harvest_lure":
                add_mitre("T1598", "Phishing for Information", "Reconnaissance")

    raw_score = sum(f.weight for f in findings)
    capped_score = min(100, raw_score)

    if capped_score >= 40:
        recs.append("Search mail logs for other recipients who received messages from the same sender IP, domain, or subject.")
        recs.append("If any user clicked links or opened attachments, revoke active sessions, reset credentials, and enforce MFA.")
    elif not recs:
        recs.append("No critical threats detected; retain standard email hygiene and user awareness practices.")

    # Preserve order while deduplicating recommendations
    unique_recs: List[str] = []
    for item in recs:
        if item not in unique_recs:
            unique_recs.append(item)

    return HeuristicResult(
        score=capped_score,
        findings=findings,
        mitre_techniques=list(mitre.values()),
        recommendations=unique_recs,
    )
