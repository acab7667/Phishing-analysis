# Master Reporting & Escalation Summarization (SOC / Higher Management / Ticketing)

> **Skop Dokumen:** Rumusan siap-hantar berdasarkan keseluruhan siasatan dan analisis bagi semua sampel emel dalam repositori **Phishing-analysis** (`sample_01`, `sample_02`, dan `sample_03`). Semua IOC telah dinyahaktifkan (*defanged*) untuk perkongsian selamat.

---

## 1. Higher Management Executive Update (Kemas Kini Pengurusan Tertinggi)

### Versi Bahasa Melayu (Sedia Hantar via Emel / Teams)

> **Subjek:** `[KEMAS KINI KESELAMATAN SIBER] Ringkasan Eksekutif Siasatan Insiden Emel Phishing (3 Kes Ditriaj)`
>
> Kepada Pengurusan Tertinggi,
>
> Pasukan SOC telah menyelesaikan analisis teknikal, penilaian model NLP/ML, serta pengesahan ancaman ke atas **3 kes emel yang dilaporkan**:
>
> - **2 kes disahkan sebagai PHISHING KRITIKAL (`P1 - Critical`):**
>   1. **Kes 01 (Pencurian Kelayakan / Microsoft Impersonation):** Penyerang menyamar sebagai *Microsoft Account Security* dengan kegagalan SPF & DMARC serta pautan HTML palsu yang menyembunyikan laman log masuk HTTP tidak disulitkan (`hxxp[:]//secure-login-verify[.]example`).
>   2. **Kes 02 (BEC Invois Tertunggak & Lampiran Berbahaya):** Penyerang menyasarkan pasukan kewangan dengan tekanan pemindahan wang segera, domain `Reply-To` palsu, URL pendek, serta lampiran berpenyamaran *double extension* (`INV-2027-0842.pdf.exe`).
> - **1 kes disahkan SELAMAT / BENIGN (`P4 - Low`):**
>   3. **Kes 03 (Buletin Kejuruteraan Sah):** Melepasi kesemua semakan SPF, DKIM, dan DMARC dengan penjajaran domain penuh (`acme-corp[.]example`) — ditutup sebagai tiada ancaman (*baseline*).
>
> **Status & Tindakan Segera:**
> - Semua IOC *defanged* (URL, domain, IP pengirim, dan hash SHA-256 lampiran) telah disenaraihitamkan untuk sekatan pada Secure Email Gateway (SEG), DNS Sinkhole, Web Proxy, dan EDR.
> - Pasukan SOC mengesyorkan penguatkuasaan polisi **DMARC `p=reject`**, sekatan lampiran *double extension* pada SEG, penggunaan MFA tahan-phishing (FIDO2/WebAuthn), dan pengesahan panggilan luar-jalur (*out-of-band*) bagi setiap permintaan pertukaran akaun bank vendor.
>
> Disediakan oleh,  
> **Pasukan Operasi Keselamatan Siber (SOC)**

### English Executive Version

> **Subject:** `[CYBERSECURITY EXECUTIVE UPDATE] Consolidated Phishing Investigation & Escalation Summary (3 Cases Triaged)`
>
> Dear Leadership,
>
> The SOC team completed full technical header forensics, static IOC/hash triage, and NLP/ML analysis across **3 reported email artifacts**:
>
> - **2 Confirmed Critical Phishing Incidents (`P1 - Critical`):**
>   1. **Case 01 (Credential Harvesting — Brand Impersonation):** Spoofed Microsoft security alert failing SPF and DMARC, leveraging HTML anchor-text spoofing to redirect employees to an unencrypted credential portal (`hxxp[:]//secure-login-verify[.]example`).
>   2. **Case 02 (BEC Overdue Invoice & Masqueraded Executable):** Finance-targeted wire-transfer lure with unaligned `Reply-To`, shortened URL, DMARC failure, and a deceptive double-extension attachment (`INV-2027-0842.pdf.exe`).
> - **1 Verified Benign Baseline (`P4 - Low`):**
>   3. **Case 03 (Authenticated Engineering Digest):** Passed SPF, DKIM, and DMARC with full domain alignment — closed as benign.
>
> **Containment & Leadership Recommendations:**
> - Block all consolidated IOCs below across SEG, DNS, Proxy, and EDR, and purge matching emails from all corporate mailboxes.
> - Enforce DMARC `p=quarantine/reject`, block executable/double-extension attachments at the gateway, mandate FIDO2/WebAuthn MFA, and require out-of-band phone verification for vendor bank-detail changes.

---

## 2. Escalation Matrix (Tier 2 / Incident Response / CISO)

| Case / Ticket | Artifact | Verdict | Risk Score | Priority | MITRE ATT&CK | Escalation Target |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| `SOC-CASE-001` | `sample_01_credential_harvest.eml` | **CONFIRMED PHISHING** | `100/100` | **P1 - Critical** | `T1566.002`, `T1656`, `T1598` | Tier 2 / IAM / CISO |
| `SOC-CASE-002` | `sample_02_malicious_invoice_attachment.eml` | **CONFIRMED PHISHING** | `100/100` | **P1 - Critical** | `T1566.001`, `T1036.007`, `T1566.002`, `T1204.002` | Tier 2 / IR / Finance Security |
| `SOC-CASE-003` | `sample_03_legitimate_newsletter.eml` | **BENIGN** | `< 25/100` | **P4 - Low** | None | Closed at Tier 1 (No Escalation) |

---

## 3. Consolidated Defanged IOC Blocklist (SEG / DNS / Proxy / EDR)

| Indicator Type | Defanged Value | Associated Case | Recommended Control |
| :--- | :--- | :--- | :--- |
| **URL** | `hxxp[:]//secure-login-verify[.]example/auth/signin?user=employee` | Case 01 | Block in Web Proxy & SEG |
| **URL** | `hxxps[:]//bit[.]ly/3exampleInvoiceVerify` | Case 02 | Inspect destination & block in Proxy/SEG |
| **Domain** | `secure-login-verify[.]example` | Case 01 | DNS Sinkhole & Proxy Block |
| **Domain** | `mail-notice[.]example` | Case 01 | SEG Sender Domain Block |
| **Domain** | `verify-session[.]example` | Case 01 | SEG Reply-To Block |
| **Domain** | `bulk-mailer-99[.]example` | Case 01 | SEG Envelope Return-Path Block |
| **Domain** | `vendor-settlements[.]example` | Case 02 | SEG Sender Domain Block |
| **Domain** | `fast-wire-desk[.]example` | Case 02 | SEG BEC Reply-To Block |
| **IPv4** | `203[.]0[.]113[.]45` | Case 01 | Firewall / SMTP Relay Block |
| **IPv4** | `198[.]51[.]100[.]42` | Case 02 | Firewall / SMTP Relay Block |
| **SHA-256** | `6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af` | Case 02 (`INV-2027-0842.pdf.exe`) | EDR Hash Ban & SIEM Retro-Hunt |
| **MD5** | `192f2e39b085315b946bcc6ca56505aa` | Case 02 (`INV-2027-0842.pdf.exe`) | Legacy AV / SEG Hash Block |

---

## 4. Ready-to-Paste Ticketing System Remarks (ServiceNow / Jira / TheHive)

### Ticket Remark — Case 01 (`SOC-CASE-001`)

```text
[SOC TRIAGE WORK NOTE | SOC-CASE-001]
Disposition : Contained & Escalated (P1 - Critical)
Verdict     : CONFIRMED PHISHING (Risk: 100/100 | Heuristic: 100 | ML: Phishing)
Artifact    : sample_01_credential_harvest.eml
Header Auth : SPF=FAIL | DKIM=NONE | DMARC=FAIL | Return-Path=MISMATCH | Reply-To=MISMATCH
Key Finding : Microsoft display-name spoofing + HTML anchor-href mismatch redirecting to plaintext HTTP credential portal (hxxp[:]//secure-login-verify[.]example/auth/signin?user=employee).
MITRE ATT&CK: T1566.002 (Spearphishing Link), T1656 (Impersonation), T1598 (Phishing for Information)
IOCs Blocked: secure-login-verify[.]example, mail-notice[.]example, verify-session[.]example, bulk-mailer-99[.]example, 203[.]0[.]113[.]45
Next Steps  : Purge matching messages across mailboxes; hunt proxy/DNS logs for victim clicks; revoke SSO sessions & reset password if any user interacted.
```

### Ticket Remark — Case 02 (`SOC-CASE-002`)

```text
[SOC TRIAGE WORK NOTE | SOC-CASE-002]
Disposition : Contained & Escalated to IR / Finance (P1 - Critical)
Verdict     : CONFIRMED PHISHING (Risk: 100/100 | Heuristic: 100 | ML: Phishing)
Artifact    : sample_02_malicious_invoice_attachment.eml
Header Auth : SPF=SOFTFAIL | DKIM=NONE | DMARC=FAIL | Reply-To=MISMATCH (fast-wire-desk[.]example)
Key Finding : Urgent overdue invoice BEC wire-transfer lure carrying double-extension payload INV-2027-0842.pdf.exe (SHA-256: 6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af) and shortened backup link (hxxps[:]//bit[.]ly/3exampleInvoiceVerify).
MITRE ATT&CK: T1566.001 (Spearphishing Attachment), T1036.007 (Double File Extension), T1566.002 (Spearphishing Link), T1204.002 (User Execution)
IOCs Blocked: SHA-256 6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af, vendor-settlements[.]example, fast-wire-desk[.]example, 198[.]51[.]100[.]42
Next Steps  : Confirm attachment blocked on SEG; retro-hunt SHA-256 across EDR; notify Finance to enforce out-of-band verification for vendor bank updates.
```

### Ticket Remark — Case 03 (`SOC-CASE-003`)

```text
[SOC TRIAGE WORK NOTE | SOC-CASE-003]
Disposition : Closed — False Positive / Benign (P4 - Low)
Verdict     : BENIGN (Risk: <25/100 | Heuristic: 0 | ML: Benign)
Artifact    : sample_03_legitimate_newsletter.eml
Header Auth : SPF=PASS | DKIM=PASS | DMARC=PASS | Return-Path=ALIGNED (acme-corp[.]example)
Summary     : Verified legitimate engineering digest with clean aligned HTTPS documentation link and zero malicious indicators. No containment required.
```
