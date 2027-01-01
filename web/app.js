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

function getExcludedDomains() {
  const raw = document.getElementById("excludeDomainsInput")?.value || "";
  return raw
    .split(/[,;\s]+/)
    .map((d) => d.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""))
    .filter(Boolean);
}

function isExcludedInternalDomain(domain, excludedList) {
  const clean = (domain || "").toLowerCase().replace(/\.$/, "");
  if (!clean || !excludedList || !excludedList.length) return false;
  return excludedList.some((ex) => clean === ex || clean.endsWith(`.${ex}`));
}

function redactEmailAddresses(text) {
  return String(text || "").replace(/([a-zA-Z0-9._%+-])([a-zA-Z0-9._%+-]*)(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g, "$1***$3");
}

function syncPrivacyIndicator() {
  const toggle = document.getElementById("enrichToggle");
  const pill = document.getElementById("privacyPill");
  const badge = document.getElementById("privacyBadge");
  if (!toggle || !pill || !badge) return;
  if (toggle.checked) {
    pill.classList.remove("safe");
    pill.classList.add("live-warn");
    badge.textContent = "LIVE DNS/RDAP ON • EXTERNAL DOMAIN LOOKUP";
  } else {
    pill.classList.remove("live-warn");
    pill.classList.add("safe");
    badge.textContent = "STRICT OFFLINE • 0 EXTERNAL TRAFFIC";
  }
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

async function enrichDomainsInBrowser(domains, excludedDomains = []) {
  const targets = domains.slice(0, 6);
  const results = await Promise.all(
    targets.map(async (domain) => {
      const org = orgDomain(domain);
      if (isExcludedInternalDomain(domain, excludedDomains)) {
        return {
          domain,
          org_domain: org,
          status: "excluded_internal",
          note: "Confidential internal domain excluded — blocked from external DNS/RDAP lookup.",
          a_records: [],
          mx_records: [],
          spf_record: "",
          dmarc_record: "",
          registration_date: null,
          domain_age_days: null,
          newly_registered: false,
        };
      }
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
async function analyzeInBrowser(rawEmail, filename, enableEnrichment, excludedDomains = []) {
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
    enrichedDomains = await enrichDomainsInBrowser([...domainSet], excludedDomains);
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
    statusBadge.textContent = "STRICT OFFLINE MODE (0 EXTERNAL TRAFFIC)";
    container.innerHTML = `<p class="muted" style="margin:0"><strong>Strict Confidential Mode Active:</strong> 0 bytes were sent outside your browser. All headers, heuristics, NLP scoring, and attachment SHA-256 hashes were computed strictly in local RAM. Enable <em>Live TI Enrichment</em> above only if you wish to query external DoH/RDAP for non-excluded domains.</p>`;
    return;
  }

  statusBadge.textContent = `ACTIVE // ${(enrichment.engines_active || []).join(" · ").toUpperCase()}`;
  const cards = [];

  for (const d of enrichment.domains || []) {
    if (d.status === "excluded_internal") {
      cards.push(`
        <div class="enrich-card">
          <div class="enrich-head">
            <code>${escapeHtml(d.domain.replace(/\./g, "[.]"))}</code>
            <span class="enrich-badge ok">INTERNAL EXCLUDED</span>
          </div>
          <p class="muted" style="margin:0;font-size:0.76rem">${escapeHtml(d.note)}</p>
        </div>
      `);
      continue;
    }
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

  // Interactive checklist (live-linked to Section 08 Reporting & Escalation!)
  const recsEl = document.getElementById("recsList");
  recsEl.innerHTML = (report.heuristics.recommendations || [])
    .map((rec, idx) => `<li><label><input type="checkbox" data-rec-idx="${idx}" /><span>${escapeHtml(rec)}</span></label></li>`)
    .join("");
  recsEl.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
    cb.addEventListener("change", updateBriefOutput);
  });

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

// ---------- Holistic Management Update, Escalation & Ticketing Brief Generator ----------
function mapPriority(severity) {
  if (severity === "Critical") return "P1 - Critical";
  if (severity === "High") return "P2 - High";
  if (severity === "Medium") return "P3 - Medium";
  return "P4 - Low";
}

function getContainmentProgress(report) {
  const allRecs = report.heuristics.recommendations || [];
  const checkboxes = document.querySelectorAll('#recsList input[type="checkbox"]');
  const completed = [];
  const pending = [];
  allRecs.forEach((rec, idx) => {
    const cb = checkboxes[idx];
    if (cb && cb.checked) completed.push(rec);
    else pending.push(rec);
  });
  return { completed, pending };
}

function buildNarrativeSummary(report, lang) {
  const findings = report.heuristics.findings || [];
  const ruleIds = new Set(findings.map((f) => f.rule_id));
  const auth = report.authentication;
  const meta = report.email_metadata;
  const vectorsBm = [];
  const vectorsEn = [];

  if (ruleIds.has("ATT_DOUBLE_EXTENSION") || ruleIds.has("ATT_HIGH_RISK_EXT")) {
    const attName = (report.iocs.attachment_hashes?.[0]?.filename) || "lampiran berisiko";
    vectorsBm.push(`penghantaran lampiran berbahaya berpenyamaran (${attName})`);
    vectorsEn.push(`malicious masqueraded attachment delivery (${attName})`);
  }
  if (ruleIds.has("URL_ANCHOR_MISMATCH") || ruleIds.has("URL_HTTP_CRED") || ruleIds.has("URL_SHORTENER")) {
    vectorsBm.push("pautan penipuan / pencurian kelayakan (credential harvesting link)");
    vectorsEn.push("deceptive credential-harvesting / obfuscated hyperlink");
  }
  if (ruleIds.has("HDR_DISPLAY_NAME_SPOOF") || !auth.reply_to_aligned || !auth.return_path_aligned) {
    vectorsBm.push("penyamaran identiti pengirim serta ketidakpadanan header Reply-To/Return-Path");
    vectorsEn.push("sender impersonation with unaligned Reply-To/Return-Path headers");
  }
  if (auth.spf === "fail" || auth.spf === "softfail" || auth.dmarc === "fail") {
    vectorsBm.push(`kegagalan pengesahan emel (SPF=${auth.spf.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()})`);
    vectorsEn.push(`email authentication failure (SPF=${auth.spf.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()})`);
  }
  if (ruleIds.has("ENRICH_NEWLY_REGISTERED_DOMAIN")) {
    vectorsBm.push("penggunaan domain baharu didaftarkan (<30 hari) melalui semakan RDAP");
    vectorsEn.push("newly registered domain (<30 days) confirmed via live RDAP telemetry");
  }
  if (ruleIds.has("ENRICH_VT_MALICIOUS_DOMAIN") || ruleIds.has("ENRICH_VT_MALICIOUS_FILE") || ruleIds.has("ENRICH_ABUSEIPDB_HIGH_RISK")) {
    vectorsBm.push("pengesahan reputasi berniat jahat daripada enjin Threat Intelligence (VirusTotal/AbuseIPDB)");
    vectorsEn.push("confirmed malicious reputation from external Threat Intelligence (VirusTotal/AbuseIPDB)");
  }

  if (report.verdict === "BENIGN") {
    return {
      bm: `Hasil siasatan menyeluruh ke atas emel bertajuk "${meta.subject || "N/A"}" daripada ${meta.from || "N/A"} mendapati mesej ini SELAMAT (BENIGN, skor risiko ${report.risk_score}/100). Semua kawalan autentikasi utama (SPF=${auth.spf.toUpperCase()}, DKIM=${auth.dkim.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()}) adalah sah dan sejajar, serta tiada pautan penipuan, lampiran berbahaya, atau corak kejuruteraan sosial dikesan.`,
      en: `End-to-end investigation of the email titled "${meta.subject || "N/A"}" from ${meta.from || "N/A"} confirms it is BENIGN (risk score ${report.risk_score}/100). Core email authentication controls (SPF=${auth.spf.toUpperCase()}, DKIM=${auth.dkim.toUpperCase()}, DMARC=${auth.dmarc.toUpperCase()}) passed with clean alignment, and no deceptive URLs, risky attachments, or social-engineering cues were observed.`,
    };
  }

  const bmDetail = vectorsBm.length ? vectorsBm.join(", ") : "pelbagai indikator heuristik dan NLP mencurigakan";
  const enDetail = vectorsEn.length ? vectorsEn.join(", ") : "multiple suspicious heuristic and NLP indicators";

  return {
    bm: `Hasil siasatan menyeluruh ke atas emel bertajuk "${meta.subject || "N/A"}" daripada ${meta.from || "N/A"} mengklasifikasikan insiden ini sebagai ${report.verdict} (Skor Risiko ${report.risk_score}/100, Tahap ${report.severity}). Siasatan mengenal pasti ${bmDetail}, yang disokong oleh model NLP/ML (${(report.ml_prediction.phishing_probability * 100).toFixed(1)}% kebarangkalian phishing).`,
    en: `End-to-end investigation of the email titled "${meta.subject || "N/A"}" from ${meta.from || "N/A"} classifies this incident as ${report.verdict} (Risk Score ${report.risk_score}/100, ${report.severity} Severity). Analysis identified ${enDetail}, corroborated by the NLP/ML classifier (${(report.ml_prediction.phishing_probability * 100).toFixed(1)}% phishing probability).`,
  };
}

function summarizeEnrichmentLines(enrichment) {
  if (!enrichment || !enrichment.enabled) {
    return "- Live TI enrichment disabled (local static analysis + SOC pivot links ready).";
  }
  const lines = [];
  for (const d of enrichment.domains || []) {
    if (d.status === "excluded_internal") {
      lines.push(`- Domain ${d.domain.replace(/\./g, "[.]")}: Confidential internal domain excluded from external DNS/RDAP lookup.`);
    } else if (d.status === "reserved_documentation") {
      lines.push(`- Domain ${d.domain.replace(/\./g, "[.]")}: RFC 2606 synthetic documentation domain (live lookup skipped).`);
    } else {
      const age = d.domain_age_days !== null && d.domain_age_days !== undefined ? `${d.domain_age_days} days old` : "age unavailable";
      const spf = d.spf_record ? "SPF present" : "SPF missing";
      const dmarc = d.dmarc_record ? "DMARC present" : "DMARC missing";
      lines.push(`- Domain ${d.domain.replace(/\./g, "[.]")}: ${age}${d.newly_registered ? " [NEWLY REGISTERED]" : ""} | ${spf} | ${dmarc} | A=${(d.a_records || []).join(",") || "none"}`);
    }
  }
  for (const vt of enrichment.virustotal || []) {
    lines.push(`- VirusTotal (${vt.type} ${vt.indicator}): malicious=${vt.malicious}, suspicious=${vt.suspicious}, harmless=${vt.harmless}`);
  }
  for (const ab of enrichment.abuseipdb || []) {
    lines.push(`- AbuseIPDB (${ab.ip.replace(/\./g, "[.]")}): ${ab.abuse_confidence_score}% abuse confidence (${ab.total_reports} reports, ISP=${ab.isp || "N/A"})`);
  }
  return lines.length ? lines.join("\n") : "- Live TI enrichment enabled; no external domains/IPs returned hits.";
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
  const redactPii = Boolean(document.getElementById("redactPiiToggle")?.checked);
  const rawMeta = report.email_metadata;
  const meta = {
    ...rawMeta,
    to: redactPii ? redactEmailAddresses(rawMeta.to || "N/A") : (rawMeta.to || "N/A"),
  };
  const findings = report.heuristics.findings || [];
  const allFindingsLines = findings.map((f) => `- [${f.severity.toUpperCase()}] (+${f.weight}) ${f.rule_id}: ${f.description}${f.evidence ? ` | Evidence: ${f.evidence}` : ""}`).join("\n") || "- None triggered";
  const mitreStr = (report.heuristics.mitre_techniques || []).map((m) => `${m.id} (${m.name} - ${m.tactic})`).join(", ") || "None mapped";
  const mlTokensStr = (report.ml_prediction.top_phishing_tokens || []).map((t) => `${t.token} (+${t.log_odds_impact})`).join(", ") || "None";

  const defangedUrls = (report.iocs.urls || []).map((u) => `${u.defanged}${u.flags?.length ? ` [${u.flags.join(", ")}]` : ""}`);
  const defangedDomains = report.iocs.defanged_domains || [];
  const defangedIps = report.iocs.defanged_ips || [];
  const attSummary = (report.iocs.attachment_hashes || []).map((a) => `${a.filename} | SHA-256: ${a.sha256}`);
  const timestamp = report.analyzed_at || new Date().toISOString();

  const narrative = buildNarrativeSummary(report, lang);
  const enrichSummary = summarizeEnrichmentLines(report.enrichment);
  const { completed, pending } = getContainmentProgress(report);

  const completedLines = completed.length
    ? completed.map((r) => `[x] ${r}`).join("\n")
    : (lang === "bm" ? "- Tiada tindakan ditanda selesai lagi dalam senarai semak." : "- No checklist items marked completed yet.");
  const pendingLines = pending.length
    ? pending.map((r, i) => `${i + 1}. ${r}`).join("\n")
    : (lang === "bm" ? "- Semua tindakan bendungan dalam senarai semak telah diselesaikan." : "- All containment checklist items have been completed.");

  const iocLines = [
    ...defangedUrls.map((u) => `- URL: ${u}`),
    ...defangedDomains.map((d) => `- Domain: ${d}`),
    ...defangedIps.map((ip) => `- IPv4: ${ip}`),
    ...attSummary.map((a) => `- Attachment: ${a}`),
  ].join("\n") || "- None extracted";

  // 1. HIGHER MANAGEMENT UPDATE
  const mgmtBm = `Subjek: [KEMAS KINI KESELAMATAN SIBER] ${ticketId} | ${report.verdict} (${priority})

Kepada Pengurusan Tertinggi,

1. RUMUSAN EKSEKUTIF
${narrative.bm}

2. PROFIL INSIDEN
- ID Kes / Tiket   : ${ticketId}
- Keputusan        : ${report.verdict} (Skor Risiko: ${report.risk_score}/100 | Keyakinan: ${conf.score}% - ${conf.label})
- Keutamaan SLA    : ${priority}
- Status Semasa    : ${statusLabels.bm[statusKey]}
- Subjek Emel      : ${meta.subject || "N/A"}
- Pengirim         : ${meta.from || "N/A"}
- Penerima         : ${meta.to || "N/A"}
- Pemetaan ATT&CK  : ${mitreStr}${extraRemark ? `\n- Catatan Siasatan : ${extraRemark}` : ""}

3. TINDAKAN TELAH DILAKSANAKAN
${completedLines}

4. TINDAKAN SETERUSNYA / CADANGAN MITIGASI
${pendingLines}

Pasukan SOC akan terus memantau telemetri gerbang emel, DNS dan endpoint serta memaklumkan pihak pengurusan sekiranya terdapat sebarang perkembangan baharu.

Disediakan oleh,
${analyst}
Masa Laporan (UTC): ${timestamp}`;

  const mgmtEn = `Subject: [CYBERSECURITY EXECUTIVE UPDATE] ${ticketId} | ${report.verdict} (${priority})

Dear Leadership / Higher Management,

1. EXECUTIVE SUMMARY
${narrative.en}

2. INCIDENT SNAPSHOT
- Case / Ticket ID : ${ticketId}
- Verdict          : ${report.verdict} (Risk Score: ${report.risk_score}/100 | Confidence: ${conf.score}% - ${conf.label})
- Priority         : ${priority}
- Current Status   : ${statusLabels.en[statusKey]}
- Email Subject    : ${meta.subject || "N/A"}
- Reported Sender  : ${meta.from || "N/A"}
- Recipient(s)     : ${meta.to || "N/A"}
- MITRE ATT&CK     : ${mitreStr}${extraRemark ? `\n- Analyst Remark   : ${extraRemark}` : ""}

3. ACTIONS COMPLETED
${completedLines}

4. PENDING ACTIONS & NEXT STEPS
${pendingLines}

The SOC team continues monitoring email gateway, DNS, and endpoint telemetry and will provide follow-up updates as needed.

Prepared by,
${analyst}
Timestamp (UTC): ${timestamp}`;

  // 2. ESCALATION NOTICE (TIER 2 / IR / CISO)
  const escBm = `=== NOTIS ESKALASI INSIDEN SOC (TIER 2 / IR / CISO) ===
ID Tiket     : ${ticketId}
Keutamaan    : ${priority}
Keputusan    : ${report.verdict} | Risiko: ${report.risk_score}/100 (Heuristik: ${report.score_breakdown.heuristic_score}, ML: ${report.score_breakdown.ml_score}%, TI Boost: +${report.score_breakdown.enrichment_boost || 0}, Keyakinan: ${conf.score}%)
Status       : ${statusLabels.bm[statusKey]}
Masa (UTC)   : ${timestamp}
Dieskalasi   : ${analyst}

[1] RUMUSAN SIASATAN
${narrative.bm}

[2] TELEMETRI HEADER & AUTENTIKASI
- Artifak     : ${report.source_name}
- Subjek      : ${meta.subject || "N/A"}
- From        : ${meta.from || "N/A"}
- To          : ${meta.to || "N/A"}
- Reply-To    : ${meta.reply_to || "N/A"} (${auth.reply_to_aligned ? "Aligned" : "MISMATCH"})
- Return-Path : ${meta.return_path || "N/A"} (${auth.return_path_aligned ? "Aligned" : "MISMATCH"})
- Autentikasi : SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()} | Hops=${auth.hop_count || 0}

[3] PENEMUAN TEKNIKAL (${findings.length} ISYARAT) & NLP/ML
- MITRE ATT&CK : ${mitreStr}
- Token ML     : ${mlTokensStr}
${allFindingsLines}

[4] KEPUTUSAN ENRICHMENT THREAT INTELLIGENCE
${enrichSummary}

[5] IOC DEFANGED (UNTUK SEKATAN SEG / DNS / PROXY / EDR)
${iocLines}

[6] STATUS TINDAKAN & PERMINTAAN ESKALASI
Selesai:
${completedLines}

Perlu Tindakan Segera:
${pendingLines}${extraRemark ? `\n\n[7] CATATAN TAMBAHAN PENGANALISIS\n${extraRemark}` : ""}`;

  const escEn = `=== SOC INCIDENT ESCALATION NOTICE (TIER 2 / IR / CISO) ===
Ticket ID    : ${ticketId}
Priority     : ${priority}
Verdict      : ${report.verdict} | Risk: ${report.risk_score}/100 (Heuristic: ${report.score_breakdown.heuristic_score}, ML: ${report.score_breakdown.ml_score}%, TI Boost: +${report.score_breakdown.enrichment_boost || 0}, Confidence: ${conf.score}%)
Status       : ${statusLabels.en[statusKey]}
Timestamp    : ${timestamp}
Escalated By : ${analyst}

[1] INVESTIGATION SUMMARY
${narrative.en}

[2] HEADER & AUTHENTICATION TELEMETRY
- Artifact    : ${report.source_name}
- Subject     : ${meta.subject || "N/A"}
- From        : ${meta.from || "N/A"}
- To          : ${meta.to || "N/A"}
- Reply-To    : ${meta.reply_to || "N/A"} (${auth.reply_to_aligned ? "Aligned" : "MISMATCH"})
- Return-Path : ${meta.return_path || "N/A"} (${auth.return_path_aligned ? "Aligned" : "MISMATCH"})
- Auth Checks : SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()} | Hops=${auth.hop_count || 0}

[3] TECHNICAL DETECTIONS (${findings.length} SIGNALS) & NLP/ML
- MITRE ATT&CK : ${mitreStr}
- ML Indicators: ${mlTokensStr}
${allFindingsLines}

[4] THREAT INTELLIGENCE ENRICHMENT
${enrichSummary}

[5] DEFANGED IOCs (SEG / DNS / PROXY / EDR BLOCKLIST)
${iocLines}

[6] CONTAINMENT STATUS & ESCALATION ASKS
Completed:
${completedLines}

Pending / Requested:
${pendingLines}${extraRemark ? `\n\n[7] ANALYST ESCALATION REMARK\n${extraRemark}` : ""}`;

  // 3. TICKETING SYSTEM WORK NOTE / REMARK
  const ticketText = `[SOC TRIAGE & INVESTIGATION WORK NOTE | ${ticketId}]
Timestamp (UTC) : ${timestamp}
Analyst         : ${analyst}
Disposition     : ${lang === "bm" ? statusLabels.bm[statusKey] : statusLabels.en[statusKey]}
Verdict / Risk  : ${report.verdict} (${report.risk_score}/100 | Severity: ${report.severity} | Priority: ${priority} | Confidence: ${conf.score}%)
Active Engines  : Headers, Heuristics, NLP/ML (${report.ml_prediction.label} ${(report.ml_prediction.phishing_probability * 100).toFixed(1)}%), ${(report.enrichment?.engines_active || []).join(", ") || "Local Only"}

--- INVESTIGATION SUMMARY ---
${lang === "bm" ? narrative.bm : narrative.en}

--- HEADER & AUTH ---
From: ${meta.from || "N/A"} | To: ${meta.to || "N/A"}
Reply-To: ${meta.reply_to || "N/A"} (Aligned=${auth.reply_to_aligned}) | Return-Path: ${meta.return_path || "N/A"} (Aligned=${auth.return_path_aligned})
Subject: ${meta.subject || "N/A"}
SPF=${auth.spf.toUpperCase()} | DKIM=${auth.dkim.toUpperCase()} | DMARC=${auth.dmarc.toUpperCase()}

--- DETECTIONS (${findings.length}) & ATT&CK ---
${allFindingsLines}
MITRE ATT&CK: ${mitreStr}

--- TI ENRICHMENT ---
${enrichSummary}

--- DEFANGED IOCs ---
${iocLines}

--- CONTAINMENT & REMARK ---
Completed:
${completedLines}
Pending:
${pendingLines}${extraRemark ? `\nAnalyst Remark: ${extraRemark}` : ""}`;

  // 4. FULL CONSOLIDATED INVESTIGATION & ESCALATION REPORT
  const fullReport = [
    `########################################################################`,
    `# FULL PHISHING INVESTIGATION, MANAGEMENT & ESCALATION REPORT`,
    `# Case ID: ${ticketId} | Generated: ${timestamp}`,
    `########################################################################`,
    "",
    lang === "bm" ? mgmtBm : mgmtEn,
    "",
    "========================================================================",
    "",
    lang === "bm" ? escBm : escEn,
    "",
    "========================================================================",
    "",
    ticketText,
  ].join("\n");

  const management = lang === "bm" ? mgmtBm : lang === "en" ? mgmtEn : `${mgmtBm}\n\n${"=".repeat(64)}\n\n${mgmtEn}`;
  const escalation = lang === "bm" ? escBm : lang === "en" ? escEn : `${escBm}\n\n${"=".repeat(64)}\n\n${escEn}`;

  return { management, escalation, ticket: ticketText, full: fullReport };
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
    full: "FULL CONSOLIDATED INVESTIGATION & ESCALATION REPORT",
  };
  outputEl.value = templates[state.activeBriefTab] || templates.management;
  if (modeLabel) modeLabel.textContent = labels[state.activeBriefTab] || labels.management;
}

// ---------- Actions ----------
async function runAnalysis() {
  const rawEmail = document.getElementById("rawEmailInput").value.trim();
  const statusEl = document.getElementById("statusText");
  const enableEnrichment = document.getElementById("enrichToggle").checked;
  const excludedDomains = getExcludedDomains();

  if (!rawEmail) {
    statusEl.textContent = "Paste an email or select a preset first.";
    showToast("Input is empty — choose a preset or drop a .eml file.");
    return;
  }

  statusEl.textContent = enableEnrichment ? "SCANNING + ENRICHING..." : "SCANNING (STRICT OFFLINE)...";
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
          excluded_domains: excludedDomains,
        }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      report = await resp.json();
    } else {
      report = await analyzeInBrowser(rawEmail, state.currentFilename, enableEnrichment, excludedDomains);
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

  ["ticketIdInput", "analystNameInput", "incidentStatusSelect", "briefLangSelect", "analystRemarksInput", "redactPiiToggle"].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("input", updateBriefOutput);
    el.addEventListener("change", updateBriefOutput);
  });

  const enrichToggle = document.getElementById("enrichToggle");
  if (enrichToggle) {
    enrichToggle.addEventListener("change", syncPrivacyIndicator);
    syncPrivacyIndicator();
  }

  document.getElementById("copyBriefBtn").addEventListener("click", () => {
    const text = document.getElementById("briefOutput")?.value || "";
    if (!text.trim()) return;
    copyText(text, "Copied brief to clipboard");
  });

  document.getElementById("downloadBriefBtn").addEventListener("click", () => {
    if (!state.lastReport) return;
    const t = generateBriefTemplates(state.lastReport);
    const ticketId = (document.getElementById("ticketIdInput")?.value || "soc-brief").replace(/[^a-zA-Z0-9_-]/g, "_");
    downloadFile(`${ticketId}_full_escalation_report.txt`, t.full, "text/plain");
    showToast("Exported complete report (.txt)");
  });
}

init();
