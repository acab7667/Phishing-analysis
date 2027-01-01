"""Report formatters (Terminal, JSON, SOC Markdown, and standalone HTML)."""

from __future__ import annotations

import html
import json
from typing import List

from .analyzer import AnalysisReport


def format_json(report: AnalysisReport) -> str:
    """Render report as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_terminal(report: AnalysisReport) -> str:
    """Render concise SOC triage summary for terminal output."""
    auth = report.authentication
    lines: List[str] = [
        "=" * 72,
        f"PHISHING ANALYSIS REPORT | {report.source_name}",
        "=" * 72,
        f"Verdict         : {report.verdict} ({report.severity})",
        f"Risk Score      : {report.risk_score}/100 (Heuristic: {report.heuristic_score} | ML: {report.ml_score} | TI Boost: +{report.enrichment.risk_boost})",
        f"Confidence      : {report.confidence_score}% ({report.confidence_label}) | TI Engines: {', '.join(report.enrichment.engines_active)}",
        f"Subject         : {report.email_metadata.get('subject', '')}",
        f"From            : {report.email_metadata.get('from', '')}",
        f"Reply-To        : {report.email_metadata.get('reply_to', '') or 'N/A'}",
        f"Return-Path     : {report.email_metadata.get('return_path', '') or 'N/A'}",
        f"Authentication  : SPF={auth.spf.upper()} | DKIM={auth.dkim.upper()} | DMARC={auth.dmarc.upper()}",
        f"ML Classifier   : {report.ml_prediction.label.upper()} ({report.ml_prediction.phishing_probability * 100:.1f}% phishing probability)",
        "-" * 72,
        f"Findings ({len(report.heuristics.findings)}):",
    ]

    if report.heuristics.findings:
        for finding in report.heuristics.findings:
            ev = f" -> {finding.evidence}" if finding.evidence else ""
            lines.append(f"  [{finding.severity.upper():8}] (+{finding.weight:2}) {finding.description}{ev}")
    else:
        lines.append("  None — no suspicious heuristic signals triggered.")

    if report.iocs.urls:
        lines.append("-" * 72)
        lines.append("Defanged URLs:")
        for url in report.iocs.urls:
            flag_str = f" [{', '.join(url.flags)}]" if url.flags else ""
            lines.append(f"  - {url.defanged}{flag_str}")

    if report.iocs.attachment_hashes:
        lines.append("-" * 72)
        lines.append("Attachments:")
        for att in report.iocs.attachment_hashes:
            lines.append(f"  - {att['filename']} | SHA-256: {att['sha256']}")

    if report.heuristics.mitre_techniques:
        lines.append("-" * 72)
        lines.append("MITRE ATT&CK:")
        for tech in report.heuristics.mitre_techniques:
            lines.append(f"  - {tech['id']} {tech['name']} ({tech['tactic']})")

    lines.append("=" * 72)
    return "\n".join(lines)


def format_markdown(report: AnalysisReport) -> str:
    """Render a complete Blue Team / SOC Markdown analysis write-up."""
    auth = report.authentication
    meta = report.email_metadata
    lines: List[str] = [
        f"# SOC Phishing Analysis Report — `{report.source_name}`",
        "",
        "## 1. Executive Summary",
        "",
        f"| Field | Value |",
        f"| :--- | :--- |",
        f"| **Analyzed At (UTC)** | `{report.analyzed_at}` |",
        f"| **Verdict** | **{report.verdict}** |",
        f"| **Severity** | **{report.severity}** |",
        f"| **Composite Risk Score** | **{report.risk_score} / 100** |",
        f"| **Confidence Index** | **{report.confidence_score}% ({report.confidence_label})** |",
        f"| **Heuristic Score** | `{report.heuristic_score} / 100` |",
        f"| **ML/NLP Phishing Probability** | `{report.ml_prediction.phishing_probability * 100:.1f}%` (`{report.ml_prediction.label}`) |",
        f"| **Enrichment Engines** | `{', '.join(report.enrichment.engines_active)}` |",
        "",
        "## 2. Email Headers & Authentication",
        "",
        "| Header / Control | Observed Value |",
        "| :--- | :--- |",
        f"| **Subject** | `{meta.get('subject', '')}` |",
        f"| **From** | `{meta.get('from', '')}` |",
        f"| **To** | `{meta.get('to', '')}` |",
        f"| **Reply-To** | `{meta.get('reply_to', '') or 'N/A'}` |",
        f"| **Return-Path** | `{meta.get('return_path', '') or 'N/A'}` |",
        f"| **Date** | `{meta.get('date', '') or 'N/A'}` |",
        f"| **SPF** | `{auth.spf.upper()}` |",
        f"| **DKIM** | `{auth.dkim.upper()}` |",
        f"| **DMARC** | `{auth.dmarc.upper()}` |",
        f"| **Return-Path Aligned** | `{'Yes' if auth.return_path_aligned else 'No'}` |",
        f"| **Reply-To Aligned** | `{'Yes' if auth.reply_to_aligned else 'No'}` |",
        "",
        "## 3. Detection Findings",
        "",
    ]

    if report.heuristics.findings:
        lines.extend([
            "| Rule ID | Category | Severity | Weight | Description | Evidence |",
            "| :--- | :--- | :--- | :---: | :--- | :--- |",
        ])
        for f in report.heuristics.findings:
            ev = f.evidence.replace("|", "\\|")
            desc = f.description.replace("|", "\\|")
            lines.append(f"| `{f.rule_id}` | {f.category} | **{f.severity.upper()}** | +{f.weight} | {desc} | `{ev}` |")
    else:
        lines.append("_No heuristic risk indicators triggered._")

    lines.extend(["", "## 4. Defanged Indicators of Compromise (IOCs)", ""])
    if report.iocs.urls:
        lines.extend([
            "### URLs",
            "| Defanged URL | Flags |",
            "| :--- | :--- |",
        ])
        for u in report.iocs.urls:
            flags = ", ".join(u.flags) if u.flags else "none"
            lines.append(f"| `{u.defanged}` | `{flags}` |")
        lines.append("")

    if report.iocs.defanged_domains:
        lines.append("### Domains")
        for dom in report.iocs.defanged_domains:
            lines.append(f"- `{dom}`")
        lines.append("")

    if report.iocs.defanged_ips:
        lines.append("### IP Addresses")
        for ip in report.iocs.defanged_ips:
            lines.append(f"- `{ip}`")
        lines.append("")

    if report.iocs.attachment_hashes:
        lines.extend([
            "### Attachment Hashes",
            "| Filename | SHA-256 | MD5 |",
            "| :--- | :--- | :--- |",
        ])
        for att in report.iocs.attachment_hashes:
            lines.append(f"| `{att['filename']}` | `{att['sha256']}` | `{att['md5']}` |")
        lines.append("")

    lines.extend(["## 5. NLP / Machine Learning Signals", ""])
    if report.ml_prediction.top_phishing_tokens:
        tokens = ", ".join(
            f"`{t['token']}` (+{t['log_odds_impact']})"
            for t in report.ml_prediction.top_phishing_tokens
        )
        lines.append(f"- **Top Phishing Indicators:** {tokens}")
    if report.ml_prediction.top_benign_tokens:
        tokens = ", ".join(
            f"`{t['token']}` ({t['log_odds_impact']})"
            for t in report.ml_prediction.top_benign_tokens
        )
        lines.append(f"- **Top Benign Indicators:** {tokens}")
    lines.append("")

    if report.heuristics.mitre_techniques:
        lines.extend([
            "## 6. MITRE ATT&CK Mapping",
            "",
            "| Technique ID | Name | Tactic |",
            "| :--- | :--- | :--- |",
        ])
        for tech in report.heuristics.mitre_techniques:
            lines.append(f"| `{tech['id']}` | {tech['name']} | {tech['tactic']} |")
        lines.append("")

    lines.extend(["## 7. Containment & Mitigation Recommendations", ""])
    for rec in report.heuristics.recommendations:
        lines.append(f"- [ ] {rec}")

    return "\n".join(lines).strip() + "\n"


def format_html(report: AnalysisReport) -> str:
    """Render a clean standalone HTML report."""
    esc = html.escape
    auth = report.authentication
    meta = report.email_metadata
    badge_color = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#16a34a",
    }.get(report.severity, "#334155")

    findings_rows = "".join(
        f"<tr><td><code>{esc(f.rule_id)}</code></td>"
        f"<td>{esc(f.category)}</td>"
        f"<td><strong>{esc(f.severity.upper())}</strong></td>"
        f"<td>+{f.weight}</td>"
        f"<td>{esc(f.description)}</td>"
        f"<td><code>{esc(f.evidence)}</code></td></tr>"
        for f in report.heuristics.findings
    ) or "<tr><td colspan='6'>No suspicious heuristic findings.</td></tr>"

    url_items = "".join(
        f"<li><code>{esc(u.defanged)}</code> "
        f"<small>({esc(', '.join(u.flags) if u.flags else 'clean')})</small></li>"
        for u in report.iocs.urls
    ) or "<li>None</li>"

    rec_items = "".join(f"<li>{esc(r)}</li>" for r in report.heuristics.recommendations)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Phishing Analysis Report - {esc(report.source_name)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
    .card {{ max-width: 980px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 2rem; border: 1px solid #334155; }}
    .badge {{ display: inline-block; padding: 0.35rem 0.75rem; border-radius: 999px; font-weight: 700; color: #fff; background: {badge_color}; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.92rem; }}
    th, td {{ border-bottom: 1px solid #334155; padding: 0.6rem; text-align: left; vertical-align: top; }}
    th {{ color: #94a3b8; }}
    code {{ background: #0f172a; padding: 0.15rem 0.35rem; border-radius: 4px; color: #38bdf8; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Phishing Analysis Report: {esc(report.source_name)}</h1>
    <p><span class="badge">{esc(report.verdict)} &bull; {report.risk_score}/100 ({esc(report.severity)})</span></p>
    <p><strong>Subject:</strong> {esc(str(meta.get('subject', '')))}<br />
       <strong>From:</strong> <code>{esc(str(meta.get('from', '')))}</code><br />
       <strong>Auth:</strong> SPF=<code>{esc(auth.spf.upper())}</code> | DKIM=<code>{esc(auth.dkim.upper())}</code> | DMARC=<code>{esc(auth.dmarc.upper())}</code><br />
       <strong>ML Score:</strong> {report.ml_score}/100 ({esc(report.ml_prediction.label)}) | <strong>Heuristic Score:</strong> {report.heuristic_score}/100</p>
    <h2>Detection Findings</h2>
    <table>
      <thead><tr><th>Rule</th><th>Category</th><th>Severity</th><th>Weight</th><th>Description</th><th>Evidence</th></tr></thead>
      <tbody>{findings_rows}</tbody>
    </table>
    <h2>Defanged URLs</h2>
    <ul>{url_items}</ul>
    <h2>Recommendations</h2>
    <ul>{rec_items}</ul>
  </div>
</body>
</html>
"""


def format_escalation_brief(report: AnalysisReport, ticket_id: str = "SOC-CASE-001") -> str:
    """Render concise Higher Management Update + Escalation & Ticketing Remark."""
    auth = report.authentication
    meta = report.email_metadata
    priority_map = {
        "Critical": "P1 - Critical",
        "High": "P2 - High",
        "Medium": "P3 - Medium",
        "Low": "P4 - Low",
    }
    priority = priority_map.get(report.severity, "P3 - Medium")
    mitre = ", ".join(f"{t['id']} ({t['name']})" for t in report.heuristics.mitre_techniques) or "None"
    iocs = [
        *(f"- URL: {u.defanged}" for u in report.iocs.urls),
        *(f"- Domain: {d}" for d in report.iocs.defanged_domains[:5]),
        *(f"- IP: {ip}" for ip in report.iocs.defanged_ips[:4]),
        *(f"- Attachment: {a['filename']} (SHA-256: {a['sha256']})" for a in report.iocs.attachment_hashes),
    ] or ["- None extracted"]
    recs = [f"{idx}. {r}" for idx, r in enumerate(report.heuristics.recommendations[:4], 1)]

    lines = [
        f"=== HIGHER MANAGEMENT UPDATE & ESCALATION BRIEF ({ticket_id}) ===",
        f"Timestamp (UTC) : {report.analyzed_at}",
        f"Verdict         : {report.verdict} ({priority})",
        f"Risk / Conf     : {report.risk_score}/100 | Confidence: {report.confidence_score}% ({report.confidence_label})",
        f"Subject         : {meta.get('subject', '') or 'N/A'}",
        f"From            : {meta.get('from', '') or 'N/A'}",
        f"Authentication  : SPF={auth.spf.upper()} | DKIM={auth.dkim.upper()} | DMARC={auth.dmarc.upper()}",
        f"MITRE ATT&CK    : {mitre}",
        "",
        "--- DEFANGED IOCs ---",
        *iocs,
        "",
        "--- CONTAINMENT & NEXT STEPS ---",
        *recs,
    ]
    return "\n".join(lines) + "\n"

