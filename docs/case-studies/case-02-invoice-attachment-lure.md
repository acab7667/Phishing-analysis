# SOC Case Study 02 — Overdue Invoice BEC Lure & Double-Extension Attachment

> **Disclaimer:** This is a synthetic, educational SOC analysis based on `samples/sample_02_malicious_invoice_attachment.eml`. The embedded attachment contains a harmless 43-byte ASCII placeholder (`SAFE_EDUCATIONAL_PLACEHOLDER_NOT_EXECUTABLE`) and is not executable code. All domains and IPs follow RFC 2606 / RFC 5737 documentation ranges.

## 1. Executive Summary

| Field | Value |
| :--- | :--- |
| **Sample File** | `samples/sample_02_malicious_invoice_attachment.eml` |
| **Verdict** | **CONFIRMED PHISHING** |
| **Severity** | **Critical** |
| **Primary Objective** | Malware Delivery & Financial Fraud (BEC Invoice Lure) |
| **Attack Vector** | Double-Extension Attachment (`T1566.001` / `T1036.007`) + Shortened URL (`T1566.002`) |

Finance personnel received a "Final Notice" overdue invoice message demanding an immediate wire transfer to updated bank details. The message failed **DMARC**, returned **SPF softfail**, routed replies to a different domain (`fast-wire-desk[.]example`), included a shortened backup URL, and carried an attachment named `INV-2027-0842.pdf.exe` attempting to masquerade as a PDF invoice.

## 2. Header & Authentication Analysis

| Control / Header | Observed Value | Assessment |
| :--- | :--- | :--- |
| **From** | `"Accounts Payable Billing" <billing@vendor-settlements.example>` | Finance-targeted lure |
| **Reply-To** | `remittance-update@fast-wire-desk.example` | **Unaligned** — classic BEC reply-redirection pattern |
| **Return-Path** | `<mailer@vendor-settlements.example>` | Aligned with `From`, but SPF failed authorization |
| **X-Originating-IP** | `198.51.100.42` | Matches `Received` relay IP |
| **SPF** | `SOFTFAIL` | Sending host not authorized in sender SPF record |
| **DKIM** | `NONE` | No cryptographic signature |
| **DMARC** | `FAIL` | Failed DMARC validation |

## 3. Attachment & Payload Static Triage

| Attribute | Value |
| :--- | :--- |
| **Filename** | `INV-2027-0842.pdf.exe` |
| **Masquerading Indicator** | Double file extension (`.pdf.exe`) — relies on Windows hiding known file extensions |
| **Content-Type** | `application/octet-stream` |
| **Size** | `43 bytes` (educational placeholder) |
| **SHA-256** | `6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af` |
| **MD5** | `192f2e39b085315b946bcc6ca56505aa` |

## 4. Defanged Indicators of Compromise (IOCs)

| Type | Defanged IOC | Context |
| :--- | :--- | :--- |
| **Attachment** | `INV-2027-0842.pdf.exe` | Deceptive double-extension payload |
| **SHA-256** | `6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af` | Attachment hash for EDR/SIEM hunting |
| **URL** | `hxxps[:]//bit[.]ly/3exampleInvoiceVerify` | URL shortener hiding final destination |
| **Domain** | `vendor-settlements[.]example` | Sender domain |
| **Domain** | `fast-wire-desk[.]example` | Unaligned BEC `Reply-To` domain |
| **IPv4** | `198[.]51[.]100[.]42` | Originating relay IP |

## 5. MITRE ATT&CK Mapping

| Technique ID | Technique Name | Tactic |
| :--- | :--- | :--- |
| `T1566.001` | Phishing: Spearphishing Attachment | Initial Access |
| `T1036.007` | Masquerading: Double File Extension | Defense Evasion |
| `T1566.002` | Phishing: Spearphishing Link | Initial Access |
| `T1204.002` | User Execution: Malicious File | Execution |

## 6. Containment & Mitigation Recommendations

- [ ] Block executable attachments (`.exe`, `.scr`, `.js`, `.hta`, `.lnk`, `.iso`) and any double-extension patterns at the Secure Email Gateway.
- [ ] Hunt for SHA-256 `6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af` across EDR telemetry and SIEM file-creation logs.
- [ ] Enforce Windows Group Policy to always display file extensions in File Explorer.
- [ ] Establish an out-of-band phone verification policy in Finance before processing any vendor bank-account changes or urgent wire transfers.
- [ ] Block `vendor-settlements[.]example`, `fast-wire-desk[.]example`, and `198[.]51[.]100[.]42`.
