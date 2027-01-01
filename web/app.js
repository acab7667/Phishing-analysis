/* Dual-mode Phishing Analysis Workbench
 * - Connected Mode: talks to Python backend (`python -m phishing_analyzer serve`)
 * - Offline / GitHub Pages Mode: full client-side .eml parser, SPF/DKIM/DMARC
 *   inspector, URL/IOC defanger, heuristic engine, and lightweight NLP scorer.
 */

const BUILTIN_SAMPLES = {
  "sample_01_credential_harvest.eml": `From: "Microsoft Account Security" <security-alert@mail-notice.example>
To: employee@company.example
Reply-To: support-desk@verify-session.example
Return-Path: <bounce@bulk-mailer-99.example>
Subject: URGENT: Your Corporate Account Will Be Suspended Within 24 Hours
Date: Fri, 01 Jan 2027 09:14:22 +0000
Message-ID: <20270101091422.98412@mail-notice.example>
Received: from mail-out.bulk-mailer-99.example (203.0.113.45) by mx.company.example; Fri, 01 Jan 2027 09:14:25 +0000
Authentication-Results: mx.company.example; spf=fail smtp.mailfrom=bulk-mailer-99.example; dkim=none; dmarc=fail header.from=mail-notice.example
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html>
<body>
<p>Dear Account Holder,</p>
<p>We detected unusual sign-in activity on your corporate mailbox. Your password will expire and your account will be locked immediately unless you verify your account within 24 hours.</p>
<p>Please confirm your identity using the secure portal below:</p>
<p><a href="http://secure-login-verify.example/auth/signin?user=employee">https://login.microsoftonline.com/verify-account</a></p>
<p>Failure to act now will result in permanent deactivation.</p>
<p>Regards,<br/>Account Security Team</p>
</body>
</html>`,

  "sample_02_malicious_invoice_attachment.eml": `From: "Accounts Payable Billing" <billing@vendor-settlements.example>
To: finance-team@company.example
Reply-To: remittance-update@fast-wire-desk.example
Return-Path: <mailer@vendor-settlements.example>
Subject: Final Notice: Overdue Invoice #INV-2027-0842 - Payment Required Immediately
Date: Fri, 01 Jan 2027 10:42:10 +0000
Message-ID: <20270101104210.4419@vendor-settlements.example>
X-Originating-IP: [198.51.100.42]
Received: from relay.vendor-settlements.example (198.51.100.42) by mx.company.example; Fri, 01 Jan 2027 10:42:14 +0000
Authentication-Results: mx.company.example; spf=softfail smtp.mailfrom=vendor-settlements.example; dkim=none; dmarc=fail header.from=vendor-settlements.example
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY-INV-842"

--BOUNDARY-INV-842
Content-Type: text/plain; charset="utf-8"

Dear Customer,

This is your final notice regarding overdue invoice #INV-2027-0842.
Please open the attached updated invoice and process the wire transfer to our updated bank details immediately to avoid service suspension.

Backup remittance portal: https://bit.ly/3exampleInvoiceVerify

Thank you,
Accounts Payable

--BOUNDARY-INV-842
Content-Type: application/octet-stream; name="INV-2027-0842.pdf.exe"
Content-Disposition: attachment; filename="INV-2027-0842.pdf.exe"
Content-Transfer-Encoding: base64

U0FGRV9FRFVDQVRJT05BTF9QTEFDRUhPTERFUl9OT1RfRVhFQ1VUQUJMRQ==
--BOUNDARY-INV-842--`,

  "sample_03_legitimate_newsletter.eml": `From: "Acme Engineering Digest" <newsletter@acme-corp.example>
To: developer@company.example
Return-Path: <newsletter@acme-corp.example>
Subject: Weekly Engineering Digest: Release v4.2 Notes & Upcoming Architecture Sync
Date: Fri, 01 Jan 2027 08:00:00 +0000
Message-ID: <20270101080000.digest@acme-corp.example>
DKIM-Signature: v=1; a=rsa-sha256; d=acme-corp.example; s=s1; bh=demoHash==; b=demoSig==
Received: from mail.acme-corp.example (192.0.2.15) by mx.company.example; Fri, 01 Jan 2027 08:00:02 +0000
Authentication-Results: mx.company.example; spf=pass smtp.mailfrom=acme-corp.example; dkim=pass header.d=acme-corp.example; dmarc=pass header.from=acme-corp.example
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Hi Team,

Here is our weekly engineering roundup covering the v4.2 deployment notes,
performance benchmarks, and next Tuesday's architecture review agenda.

Read the changelog and meeting minutes on our documentation site:
https://docs.acme-corp.example/releases/v4-2

Best regards,
Acme Engineering Team`
};

const state = {
  backendAvailable: false,
  currentFilename: "pasted_email.eml",
  lastReport: null,
};

// ---------- Helpers ----------
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function defangUrl(url) {
  let out = url.replace(/^https:\/\//i, "hxxps[:]//").replace(/^http:\/\//i, "hxxp[:]//");
  try {
    const parsed = new URL(url);
    if (parsed.host) {
      out = out.replace(parsed.host, parsed.host.replace(/\./g, "[.]"));
    }
  } catch {
    out = out.replace(/\./g, "[.]");
  }
  return out;
}

function orgDomain(domain) {
  const clean = (domain || "").toLowerCase().replace(/\.$/, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const two = parts.slice(-2).join(".");
  if (["co.uk", "com.my", "gov.my", "com.au", "com.sg"].includes(two) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return two;
}

function extractDomain(addr) {
  const match = (addr || "").match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : "";
}

// ---------- Client-side Offline Fallback Analyzer ----------
function analyzeInBrowser(rawEmail, filename) {
  const normalized = rawEmail.replace(/\r\n/g, "\n");
  const splitIdx = normalized.indexOf("\n\n");
  const headerBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const bodyBlock = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : "";

  // Unfold folded headers
  const unfolded = headerBlock.replace(/\n[ \t]+/g, " ");
  const headers = {};
  for (const line of unfolded.split("\n")) {
    const colon = line.indexOf(":");
    if (colon > 0) {
      const key = line.slice(0, colon).trim().toLowerCase();
      const val = line.slice(colon + 1).trim();
      if (!headers[key]) headers[key] = [];
      headers[key].push(val);
    }
  }

  const getHeader = (name) => (headers[name] && headers[name][0]) || "";
  const fromRaw = getHeader("from");
  const toRaw = getHeader("to");
  const subject = getHeader("subject");
  const date = getHeader("date");
  const replyToRaw = getHeader("reply-to");
  const returnPathRaw = getHeader("return-path");
  const authHeaders = (headers["authentication-results"] || []).join(" ");
  const receivedHeaders = headers["received"] || [];

  const parseAuth = (mech) => {
    const m = authHeaders.match(new RegExp(`\\b${mech}\\s*=\\s*(pass|fail|softfail|neutral|none)`, "i"));
    return m ? m[1].toLowerCase() : "none";
  };

  const spf = parseAuth("spf");
  const dkim = parseAuth("dkim");
  const dmarc = parseAuth("dmarc");

  const fromDomain = extractDomain(fromRaw);
  const rpDomain = extractDomain(returnPathRaw);
  const rtDomain = extractDomain(replyToRaw);
  const rpAligned = !rpDomain || orgDomain(fromDomain) === orgDomain(rpDomain);
  const rtAligned = !rtDomain || orgDomain(fromDomain) === orgDomain(rtDomain);

  // Extract URLs & anchor mismatches
  const urlMap = new Map();
  const anchorRe = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let anchorMatch;
  while ((anchorMatch = anchorRe.exec(bodyBlock)) !== null) {
    const href = anchorMatch[1].trim();
    const anchorText = anchorMatch[2].replace(/<[^>]+>/g, "").trim();
    if (/^https?:\/\//i.test(href)) {
      urlMap.set(href, { href, anchorText });
    }
  }
  const plainUrlRe = /https?:\/\/[^\s<>'"()\[\]]+/gi;
  for (const rawUrl of bodyBlock.match(plainUrlRe) || []) {
    const clean = rawUrl.replace(/[.,;:!?)'"]+$/, "");
    if (!urlMap.has(clean)) urlMap.set(clean, { href: clean, anchorText: "" });
  }

  const shorteners = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly"]);
  const credKw = ["login", "signin", "verify", "secure", "account", "password", "auth", "invoice", "banking"];
  const urls = [];

  for (const { href, anchorText } of urlMap.values()) {
    let domain = "";
    let scheme = "http";
    try {
      const u = new URL(href);
      domain = u.hostname.toLowerCase();
      scheme = u.protocol.replace(":", "").toLowerCase();
    } catch { /* ignore */ }
    const flags = [];
    let anchorMismatch = false;

    if (/^\d+\.\d+\.\d+\.\d+$/.test(domain)) flags.push("ip_literal_url");
    if (shorteners.has(domain) || shorteners.has(orgDomain(domain))) flags.push("url_shortener");
    if (domain.includes("xn--")) flags.push("punycode_homoglyph");
    if (credKw.some((k) => href.toLowerCase().includes(k))) {
      flags.push("credential_lure_keywords");
      if (scheme === "http") flags.push("insecure_http_credential_link");
    }
    const anchorUrl = anchorText.match(/https?:\/\/[^\s]+/i);
    if (anchorUrl) {
      try {
        const aDom = new URL(anchorUrl[0]).hostname.toLowerCase();
        if (aDom && domain && orgDomain(aDom) !== orgDomain(domain)) {
          anchorMismatch = true;
          flags.push("anchor_href_domain_mismatch");
        }
      } catch { /* ignore */ }
    }

    urls.push({
      url: href,
      defanged: defangUrl(href),
      domain,
      scheme,
      flags,
      anchor_text: anchorText,
      anchor_mismatch: anchorMismatch,
    });
  }

  // Attachments detection from MIME headers
  const attachments = [];
  const attachRe = /filename=["']?([^"'\r\n;]+)["']?/gi;
  let attMatch;
  while ((attMatch = attachRe.exec(bodyBlock)) !== null) {
    const fname = attMatch[1].trim();
    const parts = fname.toLowerCase().split(".").filter(Boolean);
    const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : "";
    const hasDouble =
      parts.length >= 3 &&
      ["pdf", "doc", "docx", "xls", "xlsx", "txt"].includes(parts[parts.length - 2]) &&
      ["exe", "scr", "bat", "cmd", "ps1", "js", "vbs", "hta", "lnk", "iso"].includes(parts[parts.length - 1]);
    attachments.push({ filename: fname, extension: ext, has_double_extension: hasDouble, sha256: "(run Python backend for exact SHA-256)" });
  }

  // Extract IPs & domains
  const ipSet = new Set();
  const ipMatches = (headerBlock + "\n" + bodyBlock).match(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g) || [];
  for (const ip of ipMatches) {
    if (!ip.startsWith("10.") && !ip.startsWith("127.") && !ip.startsWith("192.168.")) ipSet.add(ip);
  }
  const domainSet = new Set([fromDomain, rpDomain, rtDomain, ...urls.map((u) => u.domain)].filter(Boolean));

  // Heuristics
  const findings = [];
  const mitre = new Map();
  const recs = [];
  const addF = (rule_id, category, severity, weight, description, evidence = "") =>
    findings.push({ rule_id, category, severity, weight, description, evidence });
  const addM = (id, name, tactic) => mitre.set(id, { id, name, tactic });

  if (spf === "fail") { addF("AUTH_SPF_FAIL", "Authentication", "high", 20, "SPF validation failed.", "spf=fail"); recs.push("Block/quarantine messages failing SPF."); }
  else if (spf === "softfail") addF("AUTH_SPF_SOFTFAIL", "Authentication", "medium", 10, "SPF softfail detected.", "spf=softfail");
  if (dkim === "fail") addF("AUTH_DKIM_FAIL", "Authentication", "high", 15, "DKIM signature failed.", "dkim=fail");
  else if (dkim === "none" && !headers["dkim-signature"]) addF("AUTH_DKIM_MISSING", "Authentication", "low", 5, "No DKIM signature present.", "dkim=none");
  if (dmarc === "fail") { addF("AUTH_DMARC_FAIL", "Authentication", "high", 20, "DMARC policy evaluation failed.", "dmarc=fail"); recs.push("Enforce DMARC quarantine/reject policy."); }
  if (!rpAligned) addF("HDR_RETURN_PATH_MISMATCH", "Header Alignment", "medium", 12, "Return-Path domain differs from From domain.", `${fromDomain} vs ${rpDomain}`);
  if (!rtAligned) { addF("HDR_REPLY_TO_MISMATCH", "Header Alignment", "high", 15, "Reply-To domain differs from From domain.", `${fromDomain} vs ${rtDomain}`); addM("T1566", "Phishing", "Initial Access"); }

  const displaySpoof = /microsoft|paypal|apple|maybank|cimb|security|helpdesk/i.test(fromRaw) && (spf !== "pass" || dmarc !== "pass");
  if (displaySpoof) {
    addF("HDR_DISPLAY_NAME_SPOOF", "Impersonation", "high", 18, "Display name impersonates a trusted brand/team.", fromRaw);
    addM("T1656", "Impersonation", "Defense Evasion");
  }

  for (const u of urls) {
    if (u.anchor_mismatch) {
      addF("URL_ANCHOR_MISMATCH", "Links", "critical", 25, "HTML anchor text domain does not match href target.", `${u.anchor_text} -> ${u.defanged}`);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
    if (u.flags.includes("url_shortener")) {
      addF("URL_SHORTENER", "Links", "medium", 10, "Shortened URL obscures destination.", u.defanged);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
    if (u.flags.includes("insecure_http_credential_link")) {
      addF("URL_HTTP_CRED", "Links", "high", 15, "Unencrypted HTTP credential link detected.", u.defanged);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
  }

  for (const att of attachments) {
    if (att.has_double_extension) {
      addF("ATT_DOUBLE_EXTENSION", "Attachments", "critical", 35, "Attachment uses deceptive double file extension.", att.filename);
      addM("T1566.001", "Spearphishing Attachment", "Initial Access");
      addM("T1036.007", "Masquerading: Double File Extension", "Defense Evasion");
      recs.push(`Quarantine attachment '${att.filename}' and hunt hash in EDR/SIEM.`);
    }
  }

  const plainText = (subject + "\n" + bodyBlock.replace(/<[^>]+>/g, " ")).toLowerCase();
  if (/(urgent|immediately|within 24 hours|final notice|suspended|locked|act now)/.test(plainText)) {
    addF("TXT_URGENCY_PRESSURE", "Social Engineering", "medium", 12, "Urgency or suspension pressure language detected.", "urgency keywords");
  }
  if (/(verify your account|confirm your identity|password|reset your password|sahkan akaun)/.test(plainText)) {
    addF("TXT_CREDENTIAL_HARVEST_LURE", "Social Engineering", "medium", 15, "Credential-harvesting lure detected.", "account/password verification");
    addM("T1598", "Phishing for Information", "Reconnaissance");
  }
  if (/(overdue invoice|wire transfer|bank details|payment required|remittance)/.test(plainText)) {
    addF("TXT_FINANCIAL_BEC_LURE", "Social Engineering", "medium", 10, "Financial / BEC invoice pressure detected.", "invoice/wire transfer");
  }

  const heuristicScore = Math.min(100, findings.reduce((acc, f) => acc + f.weight, 0));

  // Lightweight lexical Naive-Bayes-like probability estimate for offline browser mode
  const phishWeights = {
    urgent: 1.6, suspended: 1.8, verify: 1.5, password: 1.5, locked: 1.4,
    invoice: 1.1, overdue: 1.4, wire: 1.5, immediately: 1.3, deactivation: 1.6,
    confirm: 1.1, security: 0.7, notice: 0.9, expire: 1.3, portal: 0.8,
  };
  const benignWeights = {
    newsletter: 1.8, changelog: 1.7, digest: 1.6, agenda: 1.4, release: 1.3,
    benchmarks: 1.5, meeting: 1.2, engineering: 1.4, documentation: 1.3, regards: 0.6,
  };

  let logOdds = -0.2;
  const topPhish = [];
  const topBenign = [];
  for (const [tok, w] of Object.entries(phishWeights)) {
    if (plainText.includes(tok)) { logOdds += w; topPhish.push({ token: tok, log_odds_impact: w }); }
  }
  for (const [tok, w] of Object.entries(benignWeights)) {
    if (plainText.includes(tok)) { logOdds -= w; topBenign.push({ token: tok, log_odds_impact: -w }); }
  }
  const mlProb = 1 / (1 + Math.exp(-logOdds));
  const mlScore = Math.round(mlProb * 100);

  let hybrid = Math.round(0.65 * heuristicScore + 0.35 * mlScore);
  if (heuristicScore >= 80) hybrid = Math.max(hybrid, heuristicScore);
  if (spf === "pass" && dkim === "pass" && dmarc === "pass" && heuristicScore <= 10) hybrid = Math.min(hybrid, 22);

  const verdict = hybrid >= 75 ? "CONFIRMED PHISHING" : hybrid >= 50 ? "LIKELY PHISHING" : hybrid >= 25 ? "SUSPICIOUS" : "BENIGN";
  const severity = hybrid >= 75 ? "Critical" : hybrid >= 50 ? "High" : hybrid >= 25 ? "Medium" : "Low";

  if (hybrid >= 40) {
    recs.push("Block extracted URLs/domains in web proxy, DNS sinkhole, and Secure Email Gateway.");
    recs.push("Hunt mail logs for additional recipients and reset sessions/credentials for any affected user.");
  } else if (recs.length === 0) {
    recs.push("No critical threats detected; retain standard email hygiene.");
  }

  return {
    analyzed_at: new Date().toISOString(),
    source_name: filename,
    risk_score: hybrid,
    verdict,
    severity,
    score_breakdown: { heuristic_score: heuristicScore, ml_score: mlScore },
    email_metadata: {
      subject,
      from: fromRaw,
      to: toRaw,
      date,
      reply_to: replyToRaw,
      return_path: returnPathRaw,
      attachments,
    },
    authentication: {
      spf, dkim, dmarc,
      from_domain: fromDomain,
      return_path_domain: rpDomain,
      reply_to_domain: rtDomain,
      return_path_aligned: rpAligned,
      reply_to_aligned: rtAligned,
      display_name_spoof: displaySpoof,
      hop_count: receivedHeaders.length,
    },
    iocs: {
      urls,
      domains: [...domainSet],
      defanged_domains: [...domainSet].map((d) => d.replace(/\./g, "[.]")),
      ips: [...ipSet],
      defanged_ips: [...ipSet].map((ip) => ip.replace(/\./g, "[.]")),
      attachment_hashes: attachments.map((a) => ({ filename: a.filename, sha256: a.sha256 })),
    },
    heuristics: {
      score: heuristicScore,
      findings,
      mitre_techniques: [...mitre.values()],
      recommendations: [...new Set(recs)],
    },
    ml_prediction: {
      label: mlProb >= 0.5 ? "phishing" : "benign",
      phishing_probability: Number(mlProb.toFixed(4)),
      top_phishing_tokens: topPhish.slice(0, 6),
      top_benign_tokens: topBenign.slice(0, 6),
    },
  };
}

function buildMarkdownFromReport(r) {
  if (r.markdown_report) return r.markdown_report;
  const lines = [
    `# SOC Phishing Analysis Report - ${r.source_name}`,
    "",
    `- **Verdict:** ${r.verdict} (${r.severity})`,
    `- **Risk Score:** ${r.risk_score}/100 (Heuristic: ${r.score_breakdown.heuristic_score}, ML: ${r.score_breakdown.ml_score})`,
    `- **Subject:** ${r.email_metadata.subject || "N/A"}`,
    `- **From:** ${r.email_metadata.from || "N/A"}`,
    `- **Authentication:** SPF=${r.authentication.spf.toUpperCase()} | DKIM=${r.authentication.dkim.toUpperCase()} | DMARC=${r.authentication.dmarc.toUpperCase()}`,
    "",
    "## Findings",
    ...r.heuristics.findings.map((f) => `- **[${f.severity.toUpperCase()}] (+${f.weight}) ${f.rule_id}:** ${f.description} (${f.evidence})`),
    "",
    "## Defanged IOCs",
    ...r.iocs.urls.map((u) => `- URL: \`${u.defanged}\``),
    ...r.iocs.defanged_domains.map((d) => `- Domain: \`${d}\``),
    ...r.iocs.defanged_ips.map((ip) => `- IP: \`${ip}\``),
    "",
    "## Containment Recommendations",
    ...r.heuristics.recommendations.map((rec) => `- [ ] ${rec}`),
  ];
  return lines.join("\n") + "\n";
}

// ---------- Rendering ----------
function renderReport(report) {
  state.lastReport = report;
  document.getElementById("resultsPanel").classList.remove("hidden");

  const score = report.risk_score;
  const color = score >= 75 ? "#ef4444" : score >= 50 ? "#f97316" : score >= 25 ? "#f59e0b" : "#22c55e";
  const circumference = 2 * Math.PI * 50;
  const offset = circumference * (1 - score / 100);

  const gaugeFill = document.getElementById("gaugeFill");
  gaugeFill.style.stroke = color;
  gaugeFill.style.strokeDashoffset = String(offset);

  document.getElementById("riskScoreValue").textContent = String(score);
  const verdictEl = document.getElementById("verdictBadge");
  verdictEl.textContent = report.verdict;
  verdictEl.style.background = color;
  document.getElementById("severityLabel").textContent = `Severity: ${report.severity}`;

  const hScore = report.score_breakdown.heuristic_score;
  const mScore = report.score_breakdown.ml_score;
  document.getElementById("heuristicScoreVal").textContent = `${hScore}/100`;
  document.getElementById("mlScoreVal").textContent = `${mScore}% (${report.ml_prediction.label})`;
  document.getElementById("heuristicBar").style.width = `${hScore}%`;
  document.getElementById("mlBar").style.width = `${mScore}%`;

  const auth = report.authentication;
  const chipClass = (val) => (val === "pass" ? "pass" : val === "fail" ? "fail" : "warn");
  document.getElementById("authChips").innerHTML = [
    `<span class="chip ${chipClass(auth.spf)}">SPF: ${escapeHtml(auth.spf.toUpperCase())}</span>`,
    `<span class="chip ${chipClass(auth.dkim)}">DKIM: ${escapeHtml(auth.dkim.toUpperCase())}</span>`,
    `<span class="chip ${chipClass(auth.dmarc)}">DMARC: ${escapeHtml(auth.dmarc.toUpperCase())}</span>`,
    `<span class="chip ${auth.return_path_aligned ? "pass" : "fail"}">Return-Path: ${auth.return_path_aligned ? "ALIGNED" : "MISMATCH"}</span>`,
    `<span class="chip ${auth.reply_to_aligned ? "pass" : "fail"}">Reply-To: ${auth.reply_to_aligned ? "ALIGNED" : "MISMATCH"}</span>`,
  ].join("");

  const meta = report.email_metadata;
  document.getElementById("metaGrid").innerHTML = `
    <dt>File</dt><dd><code>${escapeHtml(report.source_name)}</code></dd>
    <dt>Subject</dt><dd>${escapeHtml(meta.subject || "—")}</dd>
    <dt>From</dt><dd><code>${escapeHtml(meta.from || "—")}</code></dd>
    <dt>To</dt><dd><code>${escapeHtml(meta.to || "—")}</code></dd>
    <dt>Reply-To</dt><dd><code>${escapeHtml(meta.reply_to || "N/A")}</code></dd>
    <dt>Return-Path</dt><dd><code>${escapeHtml(meta.return_path || "N/A")}</code></dd>
  `;

  const findings = report.heuristics.findings || [];
  document.getElementById("findingsCount").textContent = String(findings.length);
  document.getElementById("findingsBody").innerHTML = findings.length
    ? findings
        .map(
          (f) => `<tr>
            <td><code>${escapeHtml(f.rule_id)}</code></td>
            <td>${escapeHtml(f.category)}</td>
            <td class="sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</td>
            <td>+${f.weight}</td>
            <td>${escapeHtml(f.description)}</td>
            <td><code>${escapeHtml(f.evidence || "—")}</code></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No suspicious heuristic signals triggered.</td></tr>`;

  // IOCs
  const iocs = report.iocs;
  const iocSections = [];
  if (iocs.urls && iocs.urls.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged URLs (${iocs.urls.length})</h3><ul class="ioc-list">${iocs.urls
      .map(
        (u) =>
          `<li><code>${escapeHtml(u.defanged)}</code>${
            u.flags && u.flags.length ? `<br/><small class="muted">Flags: ${escapeHtml(u.flags.join(", "))}</small>` : ""
          }</li>`
      )
      .join("")}</ul></div>`);
  }
  if (iocs.defanged_domains && iocs.defanged_domains.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged Domains</h3><ul class="ioc-list">${iocs.defanged_domains
      .map((d) => `<li><code>${escapeHtml(d)}</code></li>`)
      .join("")}</ul></div>`);
  }
  if (iocs.defanged_ips && iocs.defanged_ips.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged IP Addresses</h3><ul class="ioc-list">${iocs.defanged_ips
      .map((ip) => `<li><code>${escapeHtml(ip)}</code></li>`)
      .join("")}</ul></div>`);
  }
  if (iocs.attachment_hashes && iocs.attachment_hashes.length) {
    iocSections.push(`<div class="ioc-group"><h3>Attachments &amp; Hashes</h3><ul class="ioc-list">${iocs.attachment_hashes
      .map((a) => `<li><strong>${escapeHtml(a.filename)}</strong><br/><small>SHA-256: <code>${escapeHtml(a.sha256)}</code></small></li>`)
      .join("")}</ul></div>`);
  }
  document.getElementById("iocsContainer").innerHTML =
    iocSections.join("") || `<p class="muted">No external IOCs extracted.</p>`;

  // ML tokens
  const pTokens = report.ml_prediction.top_phishing_tokens || [];
  const bTokens = report.ml_prediction.top_benign_tokens || [];
  document.getElementById("mlTokensContainer").innerHTML = `
    <p class="muted">Model Verdict: <strong>${escapeHtml(report.ml_prediction.label.toUpperCase())}</strong> (${(
      report.ml_prediction.phishing_probability * 100
    ).toFixed(1)}% phishing probability)</p>
    <div class="token-tags">
      ${pTokens.map((t) => `<span class="token-tag">+ ${escapeHtml(t.token)} (${t.log_odds_impact})</span>`).join("")}
      ${bTokens.map((t) => `<span class="token-tag" style="border-color:rgba(34,197,94,0.4);color:#bbf7d0">- ${escapeHtml(t.token)} (${t.log_odds_impact})</span>`).join("")}
    </div>
  `;

  // MITRE
  const mitre = report.heuristics.mitre_techniques || [];
  document.getElementById("mitreContainer").innerHTML = mitre.length
    ? mitre
        .map((m) => `<span class="mitre-pill"><strong>${escapeHtml(m.id)}</strong> ${escapeHtml(m.name)} (${escapeHtml(m.tactic)})</span>`)
        .join("")
    : `<span class="muted">No ATT&amp;CK techniques mapped.</span>`;

  // Recommendations
  document.getElementById("recsList").innerHTML = (report.heuristics.recommendations || [])
    .map((rec) => `<li>${escapeHtml(rec)}</li>`)
    .join("");
}

// ---------- Actions ----------
async function runAnalysis() {
  const rawEmail = document.getElementById("rawEmailInput").value.trim();
  const statusEl = document.getElementById("statusText");
  if (!rawEmail) {
    statusEl.textContent = "Please paste an email or select a sample first.";
    return;
  }

  statusEl.textContent = "Analyzing...";
  try {
    let report;
    if (state.backendAvailable) {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_email: rawEmail, filename: state.currentFilename }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      report = await resp.json();
    } else {
      report = analyzeInBrowser(rawEmail, state.currentFilename);
    }
    renderReport(report);
    statusEl.textContent = `Completed (${report.verdict})`;
  } catch (err) {
    statusEl.textContent = `Analysis error: ${err.message}`;
  }
}

async function loadSample(sampleName, autoRun = false) {
  state.currentFilename = sampleName;
  const textarea = document.getElementById("rawEmailInput");
  if (state.backendAvailable) {
    try {
      const resp = await fetch(`/api/samples/${encodeURIComponent(sampleName)}`);
      if (resp.ok) {
        const data = await resp.json();
        textarea.value = data.raw_email;
      } else {
        textarea.value = BUILTIN_SAMPLES[sampleName] || "";
      }
    } catch {
      textarea.value = BUILTIN_SAMPLES[sampleName] || "";
    }
  } else {
    textarea.value = BUILTIN_SAMPLES[sampleName] || "";
  }
  document.getElementById("statusText").textContent = `Loaded ${sampleName}`;
  if (autoRun) await runAnalysis();
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------- Init ----------
async function init() {
  const badge = document.getElementById("engineBadge");
  try {
    const resp = await fetch("/api/health", { cache: "no-store" });
    if (resp.ok) {
      state.backendAvailable = true;
      badge.textContent = "Engine: Python Backend + ML";
    } else {
      badge.textContent = "Engine: Standalone Browser Mode";
    }
  } catch {
    badge.textContent = "Engine: Standalone Browser Mode";
  }

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Sample buttons
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => loadSample(btn.dataset.sample, true));
  });

  document.querySelectorAll("[data-load-and-analyze]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.querySelector('.tab-btn[data-tab="analyzer"]').click();
      await loadSample(btn.dataset.loadAndAnalyze, true);
    });
  });

  // File drag & drop + picker
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  document.getElementById("browseBtn").addEventListener("click", () => fileInput.click());

  const handleFile = (file) => {
    if (!file) return;
    state.currentFilename = file.name;
    const reader = new FileReader();
    reader.onload = () => {
      document.getElementById("rawEmailInput").value = String(reader.result || "");
      runAnalysis();
    };
    reader.readAsText(file);
  };

  fileInput.addEventListener("change", (e) => handleFile(e.target.files[0]));
  dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("dragover"); });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    handleFile(e.dataTransfer.files[0]);
  });

  // Primary buttons
  document.getElementById("analyzeBtn").addEventListener("click", runAnalysis);
  document.getElementById("clearBtn").addEventListener("click", () => {
    document.getElementById("rawEmailInput").value = "";
    document.getElementById("resultsPanel").classList.add("hidden");
    document.getElementById("statusText").textContent = "";
  });

  // Exports
  document.getElementById("copyIocsBtn").addEventListener("click", async () => {
    if (!state.lastReport) return;
    const i = state.lastReport.iocs;
    const block = [
      "=== DEFANGED URLS ===",
      ...i.urls.map((u) => u.defanged),
      "=== DEFANGED DOMAINS ===",
      ...i.defanged_domains,
      "=== DEFANGED IPS ===",
      ...i.defanged_ips,
      "=== ATTACHMENT HASHES ===",
      ...i.attachment_hashes.map((a) => `${a.filename} | SHA-256: ${a.sha256}`),
    ].join("\n");
    try {
      await navigator.clipboard.writeText(block);
      document.getElementById("statusText").textContent = "Defanged IOCs copied to clipboard!";
    } catch {
      document.getElementById("statusText").textContent = "Clipboard access unavailable in this browser context.";
    }
  });

  document.getElementById("downloadJsonBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    downloadFile(`${state.lastReport.source_name}.report.json`, JSON.stringify(state.lastReport, null, 2), "application/json");
  });

  document.getElementById("downloadMdBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    downloadFile(`${state.lastReport.source_name}.report.md`, buildMarkdownFromReport(state.lastReport), "text/markdown");
  });
}

init();
