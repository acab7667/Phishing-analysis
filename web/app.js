/* PHISH//SCAN — Minimalist Futuristic Dual-Mode Workbench
 * - Connected Mode: Python backend + full ML + DoH/RDAP + optional VirusTotal/AbuseIPDB
 * - Standalone Browser Mode (GitHub Pages): full .eml parser, SPF/DKIM/DMARC,
 *   real Web Crypto SHA-256 attachment hashing, live DoH DNS + RDAP domain age,
 *   1-click SOC pivot links (VT / URLScan / AbuseIPDB / OTX), and Confidence scoring.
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
  backendEnrichmentCaps: null,
  currentFilename: "pasted_email.eml",
  lastReport: null,
  activeBriefTab: "management",
  toastTimer: null,
};

// ---------- Helpers ----------
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(message) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  if (state.toastTimer) clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.remove("show"), 2500);
}

async function copyText(text, label = "Copied to clipboard") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    showToast("Clipboard permission unavailable in this browser context.");
  }
}

function animateNumber(el, target) {
  const start = Number(el.textContent) || 0;
  const duration = 420;
  const startTime = performance.now();
  function tick(now) {
    const progress = Math.min(1, (now - startTime) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = String(Math.round(start + (target - start) * eased));
    if (progress < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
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

function isReservedDocDomain(domain) {
  const clean = (domain || "").toLowerCase().replace(/\.$/, "");
  if (!clean) return true;
  if (["example.com", "example.org", "example.net", "localhost"].includes(clean)) return true;
  const tld = clean.split(".").pop();
  return ["example", "invalid", "test", "localhost", "local"].includes(tld);
}

// ---------- Web Crypto Real SHA-256 ----------
async function sha256FromBase64(b64String) {
  if (!window.crypto || !window.crypto.subtle) return "WebCrypto unavailable (requires HTTPS)";
  try {
    const clean = b64String.replace(/\s+/g, "");
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } catch {
    return "Unable to decode base64 payload";
  }
}

// ---------- Live Keyless Browser Enrichment (DoH + RDAP) ----------
async function fetchJsonWithTimeout(url, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { headers: { Accept: "application/json" }, signal: controller.signal });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function dohQueryBrowser(domain, type) {
  const data = await fetchJsonWithTimeout(
    `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}`
  );
  if (!data || !Array.isArray(data.Answer)) return [];
  return data.Answer.map((a) => String(a.data || "").replace(/^"|"$/g, "").trim()).filter(Boolean);
}

async function enrichDomainsInBrowser(domains) {
  const targets = domains.slice(0, 6);
  const results = await Promise.all(
    targets.map(async (domain) => {
      const org = orgDomain(domain);
      if (isReservedDocDomain(domain)) {
        return {
          domain,
          org_domain: org,
          status: "reserved_documentation",
          note: "RFC 2606 synthetic documentation domain — live DNS/RDAP lookup skipped.",
          a_records: [],
          mx_records: [],
          spf_record: "",
          dmarc_record: "",
          registration_date: null,
          domain_age_days: null,
          newly_registered: false,
        };
      }

      const [aRecs, mxRecs, txtRecs, dmarcRecs, rdap] = await Promise.all([
        dohQueryBrowser(domain, "A"),
        dohQueryBrowser(org, "MX"),
        dohQueryBrowser(org, "TXT"),
        dohQueryBrowser(`_dmarc.${org}`, "TXT"),
        fetchJsonWithTimeout(`https://rdap.org/domain/${encodeURIComponent(org)}`),
      ]);

      const spfRecord = txtRecs.find((r) => /v=spf1/i.test(r)) || "";
      const dmarcRecord = dmarcRecs.find((r) => /v=dmarc1/i.test(r)) || "";

      let regDate = null;
      let ageDays = null;
      let newlyRegistered = false;
      if (rdap && Array.isArray(rdap.events)) {
        const regEvent = rdap.events.find((e) =>
          ["registration", "registered"].includes(String(e.eventAction || "").toLowerCase())
        );
        if (regEvent && regEvent.eventDate) {
          regDate = regEvent.eventDate;
          const parsed = Date.parse(regDate);
          if (!Number.isNaN(parsed)) {
            ageDays = Math.max(0, Math.floor((Date.now() - parsed) / 86400000));
            newlyRegistered = ageDays <= 30;
          }
        }
      }

      return {
        domain,
        org_domain: org,
        status: "enriched",
        a_records: aRecs.slice(0, 4),
        mx_records: mxRecs.slice(0, 4),
        spf_record: spfRecord,
        dmarc_record: dmarcRecord,
        registration_date: regDate,
        domain_age_days: ageDays,
        newly_registered: newlyRegistered,
      };
    })
  );
  return results;
}

// ---------- Client-side Analyzer ----------
async function analyzeInBrowser(rawEmail, filename, enableEnrichment) {
  const normalized = rawEmail.replace(/\r\n/g, "\n");
  const splitIdx = normalized.indexOf("\n\n");
  const headerBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const bodyBlock = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : "";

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

  // Extract URLs
  const urlMap = new Map();
  const anchorRe = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let anchorMatch;
  while ((anchorMatch = anchorRe.exec(bodyBlock)) !== null) {
    const href = anchorMatch[1].trim();
    const anchorText = anchorMatch[2].replace(/<[^>]+>/g, "").trim();
    if (/^https?:\/\//i.test(href)) urlMap.set(href, { href, anchorText });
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

  // Extract MIME attachments + real Web Crypto SHA-256
  const attachments = [];
  const mimePartRe = /filename=["']?([^"'\r\n;]+)["']?[\s\S]*?(?:Content-Transfer-Encoding:\s*base64[\s\S]*?\n\n([A-Za-z0-9+/=\s]+?)(?:\n--|$))?/gi;
  const seenAtt = new Set();
  let attMatch;
  while ((attMatch = mimePartRe.exec(bodyBlock)) !== null) {
    const fname = attMatch[1].trim();
    if (seenAtt.has(fname)) continue;
    seenAtt.add(fname);
    const b64Payload = (attMatch[2] || "").trim();
    const parts = fname.toLowerCase().split(".").filter(Boolean);
    const ext = parts.length > 1 ? `.${parts[parts.length - 1]}` : "";
    const hasDouble =
      parts.length >= 3 &&
      ["pdf", "doc", "docx", "xls", "xlsx", "txt"].includes(parts[parts.length - 2]) &&
      ["exe", "scr", "bat", "cmd", "ps1", "js", "vbs", "hta", "lnk", "iso"].includes(parts[parts.length - 1]);
    const sha256 = b64Payload ? await sha256FromBase64(b64Payload) : "Not base64-encoded";
    attachments.push({ filename: fname, extension: ext, has_double_extension: hasDouble, sha256 });
  }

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

  if (spf === "fail") { addF("AUTH_SPF_FAIL", "Authentication", "high", 20, "SPF validation failed.", "spf=fail"); recs.push("Block or quarantine messages failing SPF."); }
  else if (spf === "softfail") addF("AUTH_SPF_SOFTFAIL", "Authentication", "medium", 10, "SPF softfail detected.", "spf=softfail");
  if (dkim === "fail") addF("AUTH_DKIM_FAIL", "Authentication", "high", 15, "DKIM signature failed.", "dkim=fail");
  else if (dkim === "none" && !headers["dkim-signature"]) addF("AUTH_DKIM_MISSING", "Authentication", "low", 5, "No DKIM signature present.", "dkim=none");
  if (dmarc === "fail") { addF("AUTH_DMARC_FAIL", "Authentication", "high", 20, "DMARC policy evaluation failed.", "dmarc=fail"); recs.push("Enforce DMARC quarantine/reject policy on gateway."); }
  if (!rpAligned) addF("HDR_RETURN_PATH_MISMATCH", "Header Alignment", "medium", 12, "Return-Path domain differs from From domain.", `${fromDomain} vs ${rpDomain}`);
  if (!rtAligned) { addF("HDR_REPLY_TO_MISMATCH", "Header Alignment", "high", 15, "Reply-To domain differs from From domain.", `${fromDomain} vs ${rtDomain}`); addM("T1566", "Phishing", "Initial Access"); }

  const displaySpoof = /microsoft|paypal|apple|maybank|cimb|security|helpdesk/i.test(fromRaw) && (spf !== "pass" || dmarc !== "pass");
  if (displaySpoof) {
    addF("HDR_DISPLAY_NAME_SPOOF", "Impersonation", "high", 18, "Display name impersonates a trusted brand or team.", fromRaw);
    addM("T1656", "Impersonation", "Defense Evasion");
  }

  for (const u of urls) {
    if (u.anchor_mismatch) {
      addF("URL_ANCHOR_MISMATCH", "Links", "critical", 25, "HTML anchor text domain does not match href target.", `${u.anchor_text} -> ${u.defanged}`);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
    if (u.flags.includes("url_shortener")) {
      addF("URL_SHORTENER", "Links", "medium", 10, "Shortened URL obscures final destination.", u.defanged);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
    if (u.flags.includes("insecure_http_credential_link")) {
      addF("URL_HTTP_CRED", "Links", "high", 15, "Unencrypted HTTP credential link detected.", u.defanged);
      addM("T1566.002", "Spearphishing Link", "Initial Access");
    }
  }

  for (const att of attachments) {
    if (att.has_double_extension) {
      addF("ATT_DOUBLE_EXTENSION", "Attachments", "critical", 35, "Attachment uses deceptive double file extension.", `${att.filename} (SHA-256: ${att.sha256.slice(0, 16)}...)`);
      addM("T1566.001", "Spearphishing Attachment", "Initial Access");
      addM("T1036.007", "Masquerading: Double File Extension", "Defense Evasion");
      recs.push(`Quarantine attachment '${att.filename}' and hunt SHA-256 hash across EDR/SIEM.`);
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

  // Optional Live Browser Enrichment (DoH + RDAP)
  let enrichedDomains = [];
  let enrichBoost = 0;
  const enginesActive = ["SOC Pivot Links", "Web Crypto SHA-256"];
  if (enableEnrichment) {
    enginesActive.unshift("DNS-over-HTTPS", "RDAP Domain Age");
    enrichedDomains = await enrichDomainsInBrowser([...domainSet]);
    for (const d of enrichedDomains) {
      if (d.status === "enriched") {
        if (d.newly_registered) {
          addF("ENRICH_NEWLY_REGISTERED_DOMAIN", "Threat Intel", "high", 20, `Domain '${d.domain}' was newly registered (${d.domain_age_days} days old).`, `RDAP=${d.registration_date}`);
          enrichBoost += 20;
        }
        if (!d.dmarc_record) {
          addF("ENRICH_MISSING_DMARC_DNS", "Threat Intel", "low", 5, `No live DMARC DNS record found for '${d.org_domain}'.`, `_dmarc.${d.org_domain}`);
          enrichBoost += 5;
        }
      }
    }
  }
  enrichBoost = Math.min(40, enrichBoost);

  const heuristicScore = Math.min(100, findings.reduce((acc, f) => acc + f.weight, 0));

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

  let hybrid = Math.round(0.65 * heuristicScore + 0.35 * mlScore) + enrichBoost;
  if (heuristicScore >= 80) hybrid = Math.max(hybrid, heuristicScore);
  if (spf === "pass" && dkim === "pass" && dmarc === "pass" && heuristicScore <= 10 && enrichBoost === 0) hybrid = Math.min(hybrid, 22);
  hybrid = Math.max(0, Math.min(100, hybrid));

  const verdict = hybrid >= 75 ? "CONFIRMED PHISHING" : hybrid >= 50 ? "LIKELY PHISHING" : hybrid >= 25 ? "SUSPICIOUS" : "BENIGN";
  const severity = hybrid >= 75 ? "Critical" : hybrid >= 50 ? "High" : hybrid >= 25 ? "Medium" : "Low";

  let confidence = 62;
  if (spf !== "none" || dmarc !== "none" || dkim !== "none") confidence += 12;
  if (plainText.length >= 40) confidence += 6;
  if (enableEnrichment) confidence += 10;
  if ((heuristicScore >= 50 && mlScore >= 50) || (heuristicScore <= 20 && mlScore <= 40)) confidence += 8;
  confidence = Math.max(40, Math.min(99, confidence));
  const confidenceLabel = confidence >= 80 ? "High" : confidence >= 65 ? "Medium" : "Moderate";

  if (hybrid >= 40) {
    recs.push("Block extracted URLs and domains in web proxy, DNS sinkhole, and Secure Email Gateway.");
    recs.push("Hunt mail logs for additional recipients and revoke SSO sessions for affected users.");
  } else if (recs.length === 0) {
    recs.push("No critical threats detected; retain standard email hygiene.");
  }

  return {
    analyzed_at: new Date().toISOString(),
    source_name: filename,
    risk_score: hybrid,
    verdict,
    severity,
    confidence: { score: confidence, label: confidenceLabel },
    score_breakdown: { heuristic_score: heuristicScore, ml_score: mlScore, enrichment_boost: enrichBoost },
    email_metadata: {
      subject, from: fromRaw, to: toRaw, date, reply_to: replyToRaw, return_path: returnPathRaw, attachments,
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
    enrichment: {
      enabled: enableEnrichment,
      engines_active: enginesActive,
      domains: enrichedDomains,
      virustotal: [],
      abuseipdb: [],
      risk_boost: enrichBoost,
    },
  };
}

function buildMarkdownFromReport(r) {
  if (r.markdown_report) return r.markdown_report;
  const conf = r.confidence || { score: 80, label: "High" };
  const enrich = r.enrichment || { engines_active: [] };
  const lines = [
    `# SOC Phishing Analysis Report - ${r.source_name}`,
    "",
    `- **Verdict:** ${r.verdict} (${r.severity})`,
    `- **Risk Score:** ${r.risk_score}/100 (Heuristic: ${r.score_breakdown.heuristic_score}, ML: ${r.score_breakdown.ml_score})`,
    `- **Confidence:** ${conf.score}% (${conf.label})`,
    `- **Enrichment Engines:** ${(enrich.engines_active || []).join(", ") || "None"}`,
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
    ...(r.iocs.attachment_hashes || []).map((a) => `- Attachment: \`${a.filename}\` (SHA-256: \`${a.sha256}\`)`),
    "",
    "## Containment Recommendations",
    ...r.heuristics.recommendations.map((rec) => `- [ ] ${rec}`),
  ];
  return lines.join("\n") + "\n";
}

// ---------- Rendering ----------
function renderPivotChips(type, value) {
  const q = encodeURIComponent(value);
  if (type === "domain") {
    return `
      <a class="pivot-link" href="https://www.virustotal.com/gui/domain/${q}" target="_blank" rel="noopener noreferrer" title="Inspect domain on VirusTotal">VT</a>
      <a class="pivot-link" href="https://urlscan.io/search/#domain:${q}" target="_blank" rel="noopener noreferrer" title="Search domain on URLScan.io">URLScan</a>
      <a class="pivot-link" href="https://otx.alienvault.com/indicator/domain/${q}" target="_blank" rel="noopener noreferrer" title="Inspect domain on AlienVault OTX">OTX</a>
    `;
  }
  if (type === "ip") {
    return `
      <a class="pivot-link" href="https://www.virustotal.com/gui/ip-address/${q}" target="_blank" rel="noopener noreferrer" title="Inspect IP on VirusTotal">VT</a>
      <a class="pivot-link" href="https://www.abuseipdb.com/check/${q}" target="_blank" rel="noopener noreferrer" title="Check IP reputation on AbuseIPDB">AbuseIPDB</a>
      <a class="pivot-link" href="https://otx.alienvault.com/indicator/ip/${q}" target="_blank" rel="noopener noreferrer" title="Inspect IP on AlienVault OTX">OTX</a>
    `;
  }
  if (type === "hash") {
    return `
      <a class="pivot-link" href="https://www.virustotal.com/gui/file/${q}" target="_blank" rel="noopener noreferrer" title="Inspect SHA-256 hash on VirusTotal">VT</a>
      <a class="pivot-link" href="https://otx.alienvault.com/indicator/file/${q}" target="_blank" rel="noopener noreferrer" title="Inspect hash on AlienVault OTX">OTX</a>
    `;
  }
  return "";
}

function renderEnrichment(enrichment) {
  const statusBadge = document.getElementById("enrichmentStatusBadge");
  const container = document.getElementById("enrichmentContainer");

  if (!enrichment || !enrichment.enabled) {
    statusBadge.textContent = "LIVE TI OFF (PIVOT LINKS ONLY)";
    container.innerHTML = `<p class="muted" style="margin:0">Live DNS-over-HTTPS and RDAP enrichment is disabled. Enable the <strong>Live TI Enrichment</strong> toggle above for real-time SPF/DMARC DNS &amp; domain age telemetry.</p>`;
    return;
  }

  statusBadge.textContent = `ACTIVE // ${(enrichment.engines_active || []).join(" · ").toUpperCase()}`;
  const cards = [];

  for (const d of enrichment.domains || []) {
    if (d.status === "reserved_documentation") {
      cards.push(`
        <div class="enrich-card">
          <div class="enrich-head">
            <code>${escapeHtml(d.domain.replace(/\./g, "[.]"))}</code>
            <span class="enrich-badge muted">RFC 2606 SYNTHETIC</span>
          </div>
          <p class="muted" style="margin:0;font-size:0.76rem">${escapeHtml(d.note)}</p>
        </div>
      `);
      continue;
    }

    const ageBadge = d.newly_registered
      ? `<span class="enrich-badge danger">NEW (${d.domain_age_days}d)</span>`
      : d.domain_age_days !== null && d.domain_age_days !== undefined
      ? `<span class="enrich-badge ok">${d.domain_age_days}d OLD</span>`
      : `<span class="enrich-badge muted">AGE N/A</span>`;

    cards.push(`
      <div class="enrich-card">
        <div class="enrich-head">
          <code>${escapeHtml(d.domain.replace(/\./g, "[.]"))}</code>
          ${ageBadge}
        </div>
        <dl class="enrich-kv">
          <dt>A REC</dt><dd>${escapeHtml((d.a_records || []).join(", ") || "None")}</dd>
          <dt>MX REC</dt><dd>${escapeHtml((d.mx_records || []).slice(0, 2).join(", ") || "None")}</dd>
          <dt>LIVE SPF</dt><dd>${d.spf_record ? "Published" : "Missing"}</dd>
          <dt>DMARC</dt><dd>${d.dmarc_record ? escapeHtml(d.dmarc_record.slice(0, 64)) : "Missing"}</dd>
          <dt>RDAP REG</dt><dd>${escapeHtml(d.registration_date ? d.registration_date.slice(0, 10) : "Unavailable")}</dd>
        </dl>
      </div>
    `);
  }

  for (const vt of enrichment.virustotal || []) {
    const cls = vt.malicious > 0 ? "danger" : vt.suspicious > 0 ? "warn" : "ok";
    cards.push(`
      <div class="enrich-card">
        <div class="enrich-head">
          <code>VT // ${escapeHtml(String(vt.indicator).slice(0, 28))}</code>
          <span class="enrich-badge ${cls}">${vt.malicious} MALICIOUS</span>
        </div>
        <dl class="enrich-kv">
          <dt>TYPE</dt><dd>${escapeHtml(vt.type)}</dd>
          <dt>STATS</dt><dd>malicious=${vt.malicious}, suspicious=${vt.suspicious}, harmless=${vt.harmless}</dd>
        </dl>
      </div>
    `);
  }

  for (const ab of enrichment.abuseipdb || []) {
    const cls = ab.abuse_confidence_score >= 50 ? "danger" : ab.abuse_confidence_score > 10 ? "warn" : "ok";
    cards.push(`
      <div class="enrich-card">
        <div class="enrich-head">
          <code>AbuseIPDB // ${escapeHtml(ab.ip.replace(/\./g, "[.]"))}</code>
          <span class="enrich-badge ${cls}">${ab.abuse_confidence_score}% ABUSE</span>
        </div>
        <dl class="enrich-kv">
          <dt>REPORTS</dt><dd>${ab.total_reports}</dd>
          <dt>ISP</dt><dd>${escapeHtml(ab.isp || "Unknown")} (${escapeHtml(ab.country_code || "?")})</dd>
        </dl>
      </div>
    `);
  }

  container.innerHTML = cards.length
    ? cards.join("")
    : `<p class="muted" style="margin:0">No external domains, IPs, or hashes eligible for live enrichment.</p>`;
}

function renderReport(report) {
  state.lastReport = report;
  document.getElementById("resultsPanel").classList.remove("hidden");

  const score = report.risk_score;
  const color = score >= 75 ? "#f87171" : score >= 50 ? "#fb923c" : score >= 25 ? "#fbbf24" : "#34d399";
  const circumference = 2 * Math.PI * 52;
  const offset = circumference * (1 - score / 100);

  const gaugeFill = document.getElementById("gaugeFill");
  gaugeFill.style.stroke = color;
  gaugeFill.style.filter = `drop-shadow(0 0 10px ${color}66)`;
  gaugeFill.style.strokeDashoffset = String(offset);

  animateNumber(document.getElementById("riskScoreValue"), score);

  const verdictEl = document.getElementById("verdictBadge");
  verdictEl.textContent = report.verdict;
  verdictEl.style.background = color;
  document.getElementById("severityLabel").textContent = `Severity: ${report.severity}`;

  const conf = report.confidence || { score: 80, label: "High" };
  document.getElementById("confidenceBadge").textContent = `Confidence: ${conf.score}% (${conf.label})`;

  const hScore = report.score_breakdown.heuristic_score;
  const mScore = report.score_breakdown.ml_score;
  document.getElementById("heuristicScoreVal").textContent = `${hScore}/100`;
  document.getElementById("mlScoreVal").textContent = `${mScore}% (${report.ml_prediction.label})`;
  document.getElementById("heuristicBar").style.width = `${hScore}%`;
  document.getElementById("mlBar").style.width = `${mScore}%`;

  // Engine telemetry chips
  const enrich = report.enrichment || { enabled: false, engines_active: [] };
  const baseTags = ["HEADERS", "HEURISTICS", "NLP/ML"];
  const liveTags = (enrich.engines_active || []).map((e) => e.toUpperCase());
  document.getElementById("activeEnginesStrip").innerHTML = [
    ...baseTags.map((t) => `<span class="engine-tag">${escapeHtml(t)}</span>`),
    ...liveTags.map((t) => `<span class="engine-tag live">${escapeHtml(t)}</span>`),
  ].join("");

  const auth = report.authentication;
  const chipClass = (val) => (val === "pass" ? "pass" : val === "fail" ? "fail" : "warn");
  document.getElementById("authChips").innerHTML = [
    `<span class="chip ${chipClass(auth.spf)}">SPF ${escapeHtml(auth.spf.toUpperCase())}</span>`,
    `<span class="chip ${chipClass(auth.dkim)}">DKIM ${escapeHtml(auth.dkim.toUpperCase())}</span>`,
    `<span class="chip ${chipClass(auth.dmarc)}">DMARC ${escapeHtml(auth.dmarc.toUpperCase())}</span>`,
    `<span class="chip ${auth.return_path_aligned ? "pass" : "fail"}">RETURN-PATH ${auth.return_path_aligned ? "ALIGNED" : "MISMATCH"}</span>`,
    `<span class="chip ${auth.reply_to_aligned ? "pass" : "fail"}">REPLY-TO ${auth.reply_to_aligned ? "ALIGNED" : "MISMATCH"}</span>`,
  ].join("");

  const meta = report.email_metadata;
  document.getElementById("metaGrid").innerHTML = `
    <dt>Artifact</dt><dd><code>${escapeHtml(report.source_name)}</code></dd>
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
            <td class="mono">+${f.weight}</td>
            <td>${escapeHtml(f.description)}</td>
            <td><code>${escapeHtml(f.evidence || "—")}</code></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No suspicious heuristic signals triggered.</td></tr>`;

  renderEnrichment(enrich);

  // Click-to-copy IOCs + 1-click TI Pivot Links
  const iocs = report.iocs;
  const iocSections = [];
  if (iocs.urls && iocs.urls.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged URLs (${iocs.urls.length})</h3><ul class="ioc-list">${iocs.urls
      .map(
        (u) =>
          `<li class="ioc-item" data-copy="${escapeHtml(u.defanged)}">
            <div><code>${escapeHtml(u.defanged)}</code>${
              u.flags && u.flags.length ? `<span class="ioc-flags">${escapeHtml(u.flags.join(" · "))}</span>` : ""
            }</div>
            <div class="ioc-actions">${u.domain ? renderPivotChips("domain", u.domain) : ""}<span class="ioc-copy-tag">COPY</span></div>
          </li>`
      )
      .join("")}</ul></div>`);
  }
  if (iocs.domains && iocs.domains.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged Domains</h3><ul class="ioc-list">${iocs.domains
      .map((rawDom, idx) => {
        const def = (iocs.defanged_domains && iocs.defanged_domains[idx]) || rawDom.replace(/\./g, "[.]");
        return `<li class="ioc-item" data-copy="${escapeHtml(def)}">
          <code>${escapeHtml(def)}</code>
          <div class="ioc-actions">${renderPivotChips("domain", rawDom)}<span class="ioc-copy-tag">COPY</span></div>
        </li>`;
      })
      .join("")}</ul></div>`);
  }
  if (iocs.ips && iocs.ips.length) {
    iocSections.push(`<div class="ioc-group"><h3>Defanged IPv4</h3><ul class="ioc-list">${iocs.ips
      .map((rawIp, idx) => {
        const def = (iocs.defanged_ips && iocs.defanged_ips[idx]) || rawIp.replace(/\./g, "[.]");
        return `<li class="ioc-item" data-copy="${escapeHtml(def)}">
          <code>${escapeHtml(def)}</code>
          <div class="ioc-actions">${renderPivotChips("ip", rawIp)}<span class="ioc-copy-tag">COPY</span></div>
        </li>`;
      })
      .join("")}</ul></div>`);
  }
  if (iocs.attachment_hashes && iocs.attachment_hashes.length) {
    iocSections.push(`<div class="ioc-group"><h3>Attachments &amp; SHA-256</h3><ul class="ioc-list">${iocs.attachment_hashes
      .map(
        (a) => `<li class="ioc-item" data-copy="${escapeHtml(a.sha256)}">
          <div><strong>${escapeHtml(a.filename)}</strong><span class="ioc-flags"><code>${escapeHtml(a.sha256)}</code></span></div>
          <div class="ioc-actions">${/^[a-f0-9]{64}$/i.test(a.sha256) ? renderPivotChips("hash", a.sha256) : ""}<span class="ioc-copy-tag">COPY</span></div>
        </li>`
      )
      .join("")}</ul></div>`);
  }

  const iocsContainer = document.getElementById("iocsContainer");
  iocsContainer.innerHTML = iocSections.join("") || `<p class="muted">No external IOCs extracted.</p>`;
  iocsContainer.querySelectorAll(".pivot-link").forEach((link) => {
    link.addEventListener("click", (e) => e.stopPropagation());
  });
  iocsContainer.querySelectorAll(".ioc-item[data-copy]").forEach((item) => {
    item.addEventListener("click", () => copyText(item.dataset.copy, "Copied IOC to clipboard"));
  });

  // ML tokens
  const pTokens = report.ml_prediction.top_phishing_tokens || [];
  const bTokens = report.ml_prediction.top_benign_tokens || [];
  document.getElementById("mlTokensContainer").innerHTML = `
    <p class="muted" style="margin-top:0">Model classification: <strong style="color:var(--text)">${escapeHtml(report.ml_prediction.label.toUpperCase())}</strong> (${(
      report.ml_prediction.phishing_probability * 100
    ).toFixed(1)}% phishing probability)</p>
    <div class="token-tags">
      ${pTokens.map((t) => `<span class="token-tag">+ ${escapeHtml(t.token)} (${t.log_odds_impact})</span>`).join("")}
      ${bTokens.map((t) => `<span class="token-tag benign">- ${escapeHtml(t.token)} (${t.log_odds_impact})</span>`).join("")}
    </div>
  `;

  // MITRE
  const mitre = report.heuristics.mitre_techniques || [];
  document.getElementById("mitreContainer").innerHTML = mitre.length
    ? mitre
        .map((m) => `<span class="mitre-pill"><strong>${escapeHtml(m.id)}</strong> ${escapeHtml(m.name)}</span>`)
        .join("")
    : `<span class="muted">No ATT&amp;CK techniques mapped.</span>`;

  // Interactive checklist
  document.getElementById("recsList").innerHTML = (report.heuristics.recommendations || [])
    .map((rec) => `<li><label><input type="checkbox" /><span>${escapeHtml(rec)}</span></label></li>`)
    .join("");

  // Auto-select sensible default disposition & generate Management / Escalation / Ticketing Briefs
  const statusSelect = document.getElementById("incidentStatusSelect");
  if (statusSelect) {
    if (report.verdict === "BENIGN") statusSelect.value = "false_positive";
    else if (report.risk_score >= 75) statusSelect.value = "contained";
    else statusSelect.value = "under_investigation";
  }
  const ticketInput = document.getElementById("ticketIdInput");
  if (ticketInput && !ticketInput.value.trim()) {
    const d = new Date();
    const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    ticketInput.value = `SOC-${ymd}-${String(Math.floor(100 + Math.random() * 900))}`;
  }
  updateBriefOutput();
}

// ---------- Management Update, Escalation & Ticketing Brief Generator ----------
function mapPriority(severity) {
  if (severity === "Critical") return "P1 - Critical";
  if (severity === "High") return "P2 - High";
  if (severity === "Medium") return "P3 - Medium";
  return "P4 - Low";
}

function generateBriefTemplates(report) {
  const ticketId = (document.getElementById("ticketIdInput")?.value || "SOC-CASE-001").trim();
  const analyst = (document.getElementById("analystNameInput")?.value || "SOC Tier 1 Analyst").trim();
  const statusKey = document.getElementById("incidentStatusSelect")?.value || "under_investigation";
  const lang = document.getElementById("briefLangSelect")?.value || "bm";
  const extraRemark = (document.getElementById("analystRemarksInput")?.value || "").trim();

  const statusLabels = {
    bm: {
      under_investigation: "Dalam Siasatan Aktif (Under Investigation)",
      contained: "Berjaya Dibendung & Disekat (Contained & Blocked)",
      escalated_clicked: "Pengguna Berinteraksi — Dieskalasi Segera (Escalated)",
      false_positive: "Positif Palsu / Selamat (Closed - Benign)",
    },
    en: {
      under_investigation: "Under Active Investigation",
      contained: "Contained & Blocked",
      escalated_clicked: "User Interacted — Escalated to IR",
      false_positive: "False Positive / Benign (Closed)",
    },
  };

  const priority = mapPriority(report.severity);
  const conf = report.confidence || { score: 85, label: "High" };
  const auth = report.authentication;
  const meta = report.email_metadata;
  const findings = report.heuristics.findings || [];
  const topFindings = findings.slice(0, 5).map((f) => `- [${f.severity.toUpperCase()}] ${f.description} (${f.evidence || f.rule_id})`).join("\n") || "- None";
  const mitreStr = (report.heuristics.mitre_techniques || []).map((m) => `${m.id} (${m.name})`).join(", ") || "None mapped";
  const defangedUrls = (report.iocs.urls || []).map((u) => u.defanged);
  const defangedDomains = report.iocs.defanged_domains || [];
  const defangedIps = report.iocs.defanged_ips || [];
  const attSummary = (report.iocs.attachment_hashes || []).map((a) => `${a.filename} [SHA-256: ${a.sha256}]`);
  const recsList = (report.heuristics.recommendations || []).slice(0, 4).map((r, idx) => `${idx + 1}. ${r}`).join("\n");
  const timestamp = report.analyzed_at || new Date().toISOString();

  const iocLines = [
    ...defangedUrls.map((u) => `- URL: ${u}`),
    ...defangedDomains.slice(0, 5).map((d) => `- Domain: ${d}`),
    ...defangedIps.slice(0, 4).map((ip) => `- IP: ${ip}`),
    ...attSummary.map((a) => `- Attachment: ${a}`),
  ].join("\n") || "- None extracted";

  // 1. HIGHER MANAGEMENT UPDATE
  const mgmtBm = `[KEMAS KINI KESELAMATAN SIBER] ${ticketId} | ${report.verdict} (${priority})

Kepada Pengurusan Tertinggi,

Berikut adalah ringkasan status siasatan insiden email yang dilaporkan kepada pasukan SOC:

1. RINGKASAN EKSEKUTIF
   - ID Kes / Tiket   : ${ticketId}
   - Klasifikasi      : ${report.verdict} (Skor Risiko: ${report.risk_score}/100 | Keyakinan: ${conf.score}%)
   - Keutamaan        : ${priority}
   - Status Semasa    : ${statusLabels.bm[statusKey]}
   - Subjek Email     : ${meta.subject || "N/A"}
   - Pengirim         : ${meta.from || "N/A"}

2. PENILAIAN IMPAK & PENEMUAN UTAMA
   - Status Autentikasi: SPF=${auth.spf.toUpperCase()}, DKIM=${auth.dkim.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()}
   - Jumlah Indikator Dikesan: ${findings.length} petunjuk risiko${findings.length ? ` (termasuk ${findings[0].description})` : ""}
   - Pemetaan MITRE ATT&CK: ${mitreStr}${extraRemark ? `\n   - Catatan Siasatan: ${extraRemark}` : ""}

3. TINDAKAN BENDUNGAN & LANGKAH SETERUSNYA
${recsList}

Pasukan SOC akan terus memantau log emel dan rangkaian serta memberi maklum balas sekiranya terdapat perkembangan lanjut.

Disediakan oleh,
${analyst}
Masa Laporan (UTC): ${timestamp}`;

  const mgmtEn = `[CYBERSECURITY UPDATE] ${ticketId} | ${report.verdict} (${priority})

Dear Leadership / Higher Management,

Please find below an executive update regarding a reported email security incident triaged by the SOC team:

1. EXECUTIVE SUMMARY
   - Case / Ticket ID : ${ticketId}
   - Verdict          : ${report.verdict} (Risk Score: ${report.risk_score}/100 | Confidence: ${conf.score}%)
   - Priority         : ${priority}
   - Current Status   : ${statusLabels.en[statusKey]}
   - Email Subject    : ${meta.subject || "N/A"}
   - Reported Sender  : ${meta.from || "N/A"}

2. IMPACT & KEY FINDINGS
   - Email Authentication: SPF=${auth.spf.toUpperCase()}, DKIM=${auth.dkim.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()}
   - Risk Signals Detected: ${findings.length} indicator(s)${findings.length ? ` (primary: ${findings[0].description})` : ""}
   - MITRE ATT&CK Mapping: ${mitreStr}${extraRemark ? `\n   - Investigation Note: ${extraRemark}` : ""}

3. CONTAINMENT ACTIONS & NEXT STEPS
${recsList}

The SOC team continues monitoring mail gateway and endpoint telemetry and will provide updates should further action be required.

Prepared by,
${analyst}
Report Timestamp (UTC): ${timestamp}`;

  // 2. ESCALATION NOTICE (TIER 2 / IR / CISO)
  const escBm = `=== NOTIS ESKALASI INSIDEN SOC (TIER 2 / IR / PENGURUSAN) ===
ID Tiket     : ${ticketId}
Keutamaan    : ${priority}
Keputusan    : ${report.verdict} | Skor: ${report.risk_score}/100 (Heuristik: ${report.score_breakdown.heuristic_score}, ML: ${report.score_breakdown.ml_score}%, Keyakinan: ${conf.score}%)
Status       : ${statusLabels.bm[statusKey]}
Masa (UTC)   : ${timestamp}
Penganalisis : ${analyst}

[1] BUTIRAN ARTIFAK EMAIL
- Fail        : ${report.source_name}
- Subjek      : ${meta.subject || "N/A"}
- From        : ${meta.from || "N/A"}
- To          : ${meta.to || "N/A"}
- Reply-To    : ${meta.reply_to || "N/A"} (${auth.reply_to_aligned ? "Aligned" : "MISMATCH"})
- Return-Path : ${meta.return_path || "N/A"} (${auth.return_path_aligned ? "Aligned" : "MISMATCH"})
- Autentikasi : SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()}

[2] PENEMUAN TEKNIKAL & TTP (MITRE ATT&CK: ${mitreStr})
${topFindings}

[3] IOC DEFANGED (UNTUK SEKATAN SEG / DNS / PROXY / EDR)
${iocLines}

[4] TINDAKAN ESKALASI DIPERLUKAN
${recsList}${extraRemark ? `\n\n[5] CATATAN TAMBAHAN PENGANALISIS\n${extraRemark}` : ""}`;

  const escEn = `=== SOC INCIDENT ESCALATION NOTICE (TIER 2 / IR / LEADERSHIP) ===
Ticket ID    : ${ticketId}
Priority     : ${priority}
Verdict      : ${report.verdict} | Risk: ${report.risk_score}/100 (Heuristic: ${report.score_breakdown.heuristic_score}, ML: ${report.score_breakdown.ml_score}%, Confidence: ${conf.score}%)
Status       : ${statusLabels.en[statusKey]}
Timestamp    : ${timestamp}
Escalated By : ${analyst}

[1] EMAIL ARTIFACT TELEMETRY
- Artifact    : ${report.source_name}
- Subject     : ${meta.subject || "N/A"}
- From        : ${meta.from || "N/A"}
- To          : ${meta.to || "N/A"}
- Reply-To    : ${meta.reply_to || "N/A"} (${auth.reply_to_aligned ? "Aligned" : "MISMATCH"})
- Return-Path : ${meta.return_path || "N/A"} (${auth.return_path_aligned ? "Aligned" : "MISMATCH"})
- Auth Checks : SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()}

[2] TECHNICAL FINDINGS & TTPs (MITRE ATT&CK: ${mitreStr})
${topFindings}

[3] DEFANGED IOCs (FOR SEG / DNS / PROXY / EDR BLOCKING)
${iocLines}

[4] REQUESTED ESCALATION ACTIONS
${recsList}${extraRemark ? `\n\n[5] ANALYST ESCALATION REMARK\n${extraRemark}` : ""}`;

  // 3. TICKETING SYSTEM WORK NOTE / REMARK
  const ticketText = `[SOC TRIAGE WORK NOTE | ${ticketId}]
Timestamp (UTC) : ${timestamp}
Analyst         : ${analyst}
Disposition     : ${lang === "bm" ? statusLabels.bm[statusKey] : statusLabels.en[statusKey]}
Verdict / Risk  : ${report.verdict} (${report.risk_score}/100 | Severity: ${report.severity} | Priority: ${priority} | Confidence: ${conf.score}%)
Engines Used    : Headers, Heuristics, NLP/ML (${report.ml_prediction.label} ${(report.ml_prediction.phishing_probability * 100).toFixed(1)}%), ${(report.enrichment?.engines_active || []).join(", ") || "Local Only"}

--- HEADER & AUTH SUMMARY ---
From: ${meta.from || "N/A"} | Reply-To: ${meta.reply_to || "N/A"} | Return-Path: ${meta.return_path || "N/A"}
Subject: ${meta.subject || "N/A"}
SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()} | RP-Aligned=${auth.return_path_aligned} | RT-Aligned=${auth.reply_to_aligned}

--- KEY DETECTIONS (${findings.length}) ---
${topFindings}
MITRE ATT&CK: ${mitreStr}

--- DEFANGED IOCs ---
${iocLines}

--- ACTIONS / REMARK ---
${recsList}${extraRemark ? `\nAnalyst Note: ${extraRemark}` : ""}`;

  const management = lang === "bm" ? mgmtBm : lang === "en" ? mgmtEn : `${mgmtBm}\n\n${"=".repeat(64)}\n\n${mgmtEn}`;
  const escalation = lang === "bm" ? escBm : lang === "en" ? escEn : `${escBm}\n\n${"=".repeat(64)}\n\n${escEn}`;

  return { management, escalation, ticket: ticketText };
}

function updateBriefOutput() {
  if (!state.lastReport) return;
  const templates = generateBriefTemplates(state.lastReport);
  const outputEl = document.getElementById("briefOutput");
  const modeLabel = document.getElementById("briefModeLabel");
  if (!outputEl) return;

  const labels = {
    management: "HIGHER MANAGEMENT UPDATE — READY TO SEND",
    escalation: "ESCALATION NOTICE (TIER 2 / IR / CISO) — READY TO SEND",
    ticket: "TICKETING SYSTEM WORK NOTE / REMARK — READY TO PASTE",
  };
  outputEl.value = templates[state.activeBriefTab] || templates.management;
  if (modeLabel) modeLabel.textContent = labels[state.activeBriefTab] || labels.management;
}

// ---------- Actions ----------
async function runAnalysis() {
  const rawEmail = document.getElementById("rawEmailInput").value.trim();
  const statusEl = document.getElementById("statusText");
  const enableEnrichment = document.getElementById("enrichToggle").checked;

  if (!rawEmail) {
    statusEl.textContent = "Paste an email or select a preset first.";
    showToast("Input is empty — choose a preset or drop a .eml file.");
    return;
  }

  statusEl.textContent = enableEnrichment ? "SCANNING + ENRICHING..." : "SCANNING...";
  try {
    let report;
    if (state.backendAvailable) {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          raw_email: rawEmail,
          filename: state.currentFilename,
          enrich: enableEnrichment,
        }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      report = await resp.json();
    } else {
      report = await analyzeInBrowser(rawEmail, state.currentFilename, enableEnrichment);
    }
    renderReport(report);
    const conf = report.confidence ? ` · ${report.confidence.score}% conf` : "";
    statusEl.textContent = `VERDICT // ${report.verdict} (${report.risk_score}/100${conf})`;
    showToast(`Scan complete — ${report.verdict} (${report.risk_score}/100)`);
  } catch (err) {
    statusEl.textContent = `ERROR // ${err.message}`;
    showToast(`Scan failed: ${err.message}`);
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
  document.getElementById("statusText").textContent = `LOADED // ${sampleName}`;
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
  const dot = document.getElementById("engineDot");
  try {
    const resp = await fetch("/api/health", { cache: "no-store" });
    if (resp.ok) {
      const data = await resp.json();
      state.backendAvailable = true;
      state.backendEnrichmentCaps = data.enrichment || null;
      const extras = [];
      if (data.enrichment && data.enrichment.virustotal) extras.push("VT");
      if (data.enrichment && data.enrichment.abuseipdb) extras.push("ABUSEIPDB");
      badge.textContent = extras.length ? `PYTHON + ML + ${extras.join("/")}` : "PYTHON + ML + DoH/RDAP";
      dot.style.background = "#34d399";
      dot.style.boxShadow = "0 0 10px #34d399";
    } else {
      badge.textContent = "BROWSER + DoH/RDAP";
    }
  } catch {
    badge.textContent = "BROWSER + DoH/RDAP";
  }

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Sample presets
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => loadSample(btn.dataset.sample, true));
  });

  document.querySelectorAll("[data-load-and-analyze]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      document.querySelector('.tab-btn[data-tab="analyzer"]').click();
      await loadSample(btn.dataset.loadAndAnalyze, true);
      window.scrollTo({ top: 0, behavior: "smooth" });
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

  // Keyboard shortcut: Ctrl/Cmd + Enter
  document.getElementById("rawEmailInput").addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      runAnalysis();
    }
  });

  // Primary buttons
  document.getElementById("analyzeBtn").addEventListener("click", runAnalysis);
  document.getElementById("clearBtn").addEventListener("click", () => {
    document.getElementById("rawEmailInput").value = "";
    document.getElementById("resultsPanel").classList.add("hidden");
    document.getElementById("statusText").textContent = "";
    showToast("Workspace reset");
  });

  // Exports
  document.getElementById("copyIocsBtn").addEventListener("click", () => {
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
    copyText(block, "All defanged IOCs copied");
  });

  document.getElementById("downloadJsonBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    downloadFile(`${state.lastReport.source_name}.report.json`, JSON.stringify(state.lastReport, null, 2), "application/json");
    showToast("Downloaded JSON report");
  });

  document.getElementById("downloadMdBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    downloadFile(`${state.lastReport.source_name}.report.md`, buildMarkdownFromReport(state.lastReport), "text/markdown");
    showToast("Downloaded SOC Markdown report");
  });

  // Management Escalation & Ticketing Brief controls
  document.querySelectorAll(".brief-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".brief-tab").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      state.activeBriefTab = btn.dataset.brief;
      updateBriefOutput();
    });
  });

  ["ticketIdInput", "analystNameInput", "incidentStatusSelect", "briefLangSelect", "analystRemarksInput"].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("input", updateBriefOutput);
    el.addEventListener("change", updateBriefOutput);
  });

  document.getElementById("copyBriefBtn").addEventListener("click", () => {
    const text = document.getElementById("briefOutput")?.value || "";
    if (!text.trim()) return;
    copyText(text, "Copied brief to clipboard");
  });

  document.getElementById("downloadBriefBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    const t = generateBriefTemplates(state.lastReport);
    const combined = [
      t.management,
      "\n" + "=".repeat(72) + "\n",
      t.escalation,
      "\n" + "=".repeat(72) + "\n",
      t.ticket,
    ].join("\n");
    const ticketId = (document.getElementById("ticketIdInput")?.value || "soc-brief").replace(/[^a-zA-Z0-9_-]/g, "_");
    downloadFile(`${ticketId}_escalation_and_ticket_brief.txt`, combined, "text/plain");
    showToast("Exported all 3 briefs (.txt)");
  });
}

init();
