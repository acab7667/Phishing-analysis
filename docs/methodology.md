# Phishing Email Triage & Analysis Methodology (SOC / Blue Team Playbook)

This playbook documents the repeatable defensive methodology used by SOC analysts and implemented in the **Phishing Analysis Toolkit**.

## 1. End-to-End Triage Workflow

```mermaid
flowchart LR
    A["1. Safe Acquisition (.eml)"] --> B["2. Header & Auth Inspection"]
    B --> C["3. URL, Body & Attachment Analysis"]
    C --> D["4. Hybrid Scoring (Rules + NLP/ML)"]
    D --> E["5. IOC Defanging & Reporting"]
    E --> F["6. Containment & Detection Engineering"]
```

## 2. Phase 1 — Safe Acquisition & Handling

- Always collect the original message as **RFC 5322 `.eml`** (or `.msg`) so full SMTP headers (`Received`, `Authentication-Results`, `Return-Path`, `DKIM-Signature`) are preserved.
- Never click links or open attachments on a corporate workstation.
- Perform static inspection first (headers, raw MIME parts, HTML `href` extraction, cryptographic hashing). Only detonate suspicious attachments inside an isolated, instrumented sandbox.

## 3. Phase 2 — Email Header & Authentication Inspection

| Control | Header Field | What It Verifies | Suspicious Signal |
| :--- | :--- | :--- | :--- |
| **SPF** | `Authentication-Results` / `Received-SPF` | Sending IP is authorized by envelope `Return-Path` domain's DNS TXT record | `fail` or `softfail` |
| **DKIM** | `DKIM-Signature` / `Authentication-Results` | Cryptographic integrity of signed headers and body | `fail` or missing signature on high-value brand |
| **DMARC** | `Authentication-Results` | Policy enforcement + alignment between `From` and SPF/DKIM domains | `fail` or unaligned `Return-Path` |
| **Reply-To Alignment** | `Reply-To` vs `From` | Where user replies are routed | Different organizational domain (common in BEC) |
| **Display-Name Spoofing** | `From` display name vs address | Brand or executive impersonation | Trusted brand/executive name paired with unrelated domain |
| **Mail Routing Path** | `Received` (read bottom-to-top) | Originating mail server IP and relay hops | Unexpected geography, residential/bulletproof ASN, or forged timestamps |

## 4. Phase 3 — URL, Body & Attachment Analysis

### URL & Link Inspection
- **Anchor vs. Href Mismatch:** Visible text says `https://login.trusted.example` while `<a href="...">` points to an attacker-controlled host.
- **Obfuscation Techniques:** URL shorteners (`bit.ly`, `tinyurl.com`), raw IPv4 URLs, `@` userinfo redirection, Punycode/IDN homoglyphs (`xn--`), and excessive subdomains.
- **Credential-Harvesting Paths:** Paths containing `/login`, `/verify`, `/signin`, `/sso`, `/auth`, or `/password` on unaligned external domains—especially over unencrypted `http://`.

### Attachment Static Analysis
- **Deceptive Double Extensions:** e.g., `invoice.pdf.exe`, `remittance.docx.scr`.
- **High-Risk Executables & Scripts:** `.exe`, `.scr`, `.js`, `.vbs`, `.ps1`, `.hta`, `.lnk`, `.iso`, `.img`, `.msi`.
- **Macro & Smuggling Containers:** `.docm`, `.xlsm`, `.html`/`.htm` (HTML smuggling), `.svg`, password-protected `.zip`/`.rar`.
- **Cryptographic Hashing:** Compute `SHA-256` and `MD5` immediately before any dynamic analysis to check threat intelligence feeds and hunt across EDR/SIEM.

### Social Engineering & NLP Cues
- Artificial urgency (`within 24 hours`, `final notice`, `immediately`).
- Fear/consequence framing (`account suspended`, `permanent deactivation`, `legal action`).
- Financial/BEC pressure (`updated bank details`, `wire transfer`, `gift cards`).

## 5. Phase 4 — IOC Defanging Standards

Never share live malicious links or domains in tickets, chat, or Markdown reports. Standard defanging format used by this toolkit:

| IOC Type | Raw (Unsafe) | Defanged (Safe) |
| :--- | :--- | :--- |
| HTTPS URL | `https://phish.example/login` | `hxxps[:]//phish[.]example/login` |
| HTTP URL | `http://phish.example/login` | `hxxp[:]//phish[.]example/login` |
| Domain | `phish.example` | `phish[.]example` |
| IPv4 Address | `203.0.113.45` | `203[.]0[.]113[.]45` |
| Email Address | `alert@phish.example` | `alert[@]phish[.]example` |

## 6. Phase 5 — Containment & Remediation Checklist

1. **Email Gateway (SEG):** Quarantine/purge matching messages across all corporate mailboxes by `Message-ID`, sender domain, subject, or attachment hash.
2. **Network Controls:** Block defanged phishing domains, URLs, and originating IPs at DNS sinkhole, web proxy, and firewall.
3. **Endpoint / Identity Response (if user interacted):**
   - Revoke active OAuth/SSO tokens and force password reset.
   - Verify MFA enrollment and audit mailbox forwarding rules (`Inbox Rules`) for persistence.
   - Isolate affected endpoints if an attachment was executed.
4. **Detection Engineering:** Convert confirmed patterns into YARA and Sigma rules (see `docs/detection-rules/`) and update user awareness materials.
