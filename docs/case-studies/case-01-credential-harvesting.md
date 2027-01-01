# SOC Case Study 01 — Credential Harvesting & HTML Anchor Spoofing

> **Disclaimer:** This is a synthetic, educational SOC analysis based on `samples/sample_01_credential_harvest.eml`. All domains (`.example` per RFC 2606) and IP addresses (`203.0.113.0/24` per RFC 5737) are reserved documentation identifiers.

## 1. Executive Summary

| Field | Value |
| :--- | :--- |
| **Sample File** | `samples/sample_01_credential_harvest.eml` |
| **Verdict** | **CONFIRMED PHISHING** |
| **Severity** | **Critical** |
| **Primary Objective** | Corporate Credential Harvesting (Microsoft 365 Impersonation) |
| **Attack Vector** | Deceptive HTML Hyperlink (`T1566.002`) + Brand Impersonation (`T1656`) |

An external attacker sent an HTML email impersonating **Microsoft Account Security**, warning of imminent account suspension within 24 hours. The email failed both **SPF** and **DMARC**, lacked a **DKIM** signature, used mismatched `Return-Path` and `Reply-To` domains, and masked an unencrypted HTTP credential-harvesting link behind a legitimate-looking display URL.

## 2. Header & Authentication Analysis

| Control / Header | Observed Value | Assessment |
| :--- | :--- | :--- |
| **From** | `"Microsoft Account Security" <security-alert@mail-notice.example>` | Display-name impersonation (`Microsoft`) on unrelated domain |
| **Reply-To** | `support-desk@verify-session.example` | **Unaligned** — redirects replies to a second external domain |
| **Return-Path** | `<bounce@bulk-mailer-99.example>` | **Unaligned** — envelope sender differs from `From` |
| **Received IP** | `203.0.113.45` | External bulk-mailer infrastructure |
| **SPF** | `FAIL` | Sending IP is unauthorized for envelope domain |
| **DKIM** | `NONE` | Message is unsigned |
| **DMARC** | `FAIL` | Domain alignment and authentication failed |

## 3. Body & Link Deconstruction

The HTML body embeds a classic **anchor-text spoofing** lure:

```html
<a href="http://secure-login-verify.example/auth/signin?user=employee">
  https://login.microsoftonline.com/verify-account
</a>
```

- **What the victim sees:** `https://login.microsoftonline.com/verify-account`
- **Where the link actually goes:** `hxxp[:]//secure-login-verify[.]example/auth/signin?user=employee`
- **Additional risk flags:** Uses plaintext `http://` alongside credential keywords (`auth`, `signin`, `login`, `verify`) and pre-fills the victim username parameter (`?user=employee`) to increase realism on the fake login page.

## 4. Defanged Indicators of Compromise (IOCs)

| Type | Defanged IOC | Context |
| :--- | :--- | :--- |
| **URL** | `hxxp[:]//secure-login-verify[.]example/auth/signin?user=employee` | Credential harvesting landing page |
| **Domain** | `secure-login-verify[.]example` | Phishing landing host |
| **Domain** | `mail-notice[.]example` | Spoofed `From` domain |
| **Domain** | `verify-session[.]example` | Unaligned `Reply-To` domain |
| **Domain** | `bulk-mailer-99[.]example` | Envelope `Return-Path` domain |
| **IPv4** | `203[.]0[.]113[.]45` | Originating SMTP relay |
| **Email** | `security-alert[@]mail-notice[.]example` | Sender address |

## 5. MITRE ATT&CK Mapping

| Technique ID | Technique Name | Tactic |
| :--- | :--- | :--- |
| `T1566.002` | Phishing: Spearphishing Link | Initial Access |
| `T1656` | Impersonation | Defense Evasion |
| `T1598` | Phishing for Information | Reconnaissance |

## 6. Containment & Mitigation Recommendations

- [ ] Purge all messages matching `mail-notice[.]example`, `bulk-mailer-99[.]example`, or subject `"Your Corporate Account Will Be Suspended Within 24 Hours"` from user mailboxes.
- [ ] Block `secure-login-verify[.]example` and `203[.]0[.]113[.]45` at DNS resolver, web proxy, and Secure Email Gateway.
- [ ] Enforce DMARC policy (`p=quarantine` or `p=reject`) and SEG external-sender warning banners.
- [ ] Search proxy/DNS logs for any endpoint connecting to `secure-login-verify[.]example`; revoke SSO tokens and reset passwords for affected accounts.
- [ ] Deploy phishing-resistant MFA (FIDO2 / WebAuthn) which binds authentication to the real origin domain and defeats lookalike credential pages.
