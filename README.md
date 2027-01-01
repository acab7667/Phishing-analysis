# Phishing-analysis

A comprehensive, zero-dependency **Defensive Phishing Email Analysis Toolkit, NLP/ML Classifier, Interactive Web Workbench, and SOC / Blue Team Case Study Repository**.

> **Live Web Workbench (GitHub Pages):** https://acab7667.github.io/Phishing-analysis/

Built for cybersecurity analysts, SOC triage training, threat hunting, and educational phishing defense.

---

## Key Features

- **`.eml` Header & Authentication Inspector** — Parses RFC 5322 emails, evaluates **SPF / DKIM / DMARC** verdicts, checks `From` vs `Return-Path` and `Reply-To` organizational domain alignment, traces `Received` relay hops, and flags display-name brand impersonation.
- **URL, Attachment & IOC Extraction + Auto-Defanging** — Extracts plain-text and HTML links, detects **anchor-text vs `href` spoofing**, URL shorteners, raw IP URLs, Punycode (`xn--`), risky/double-extension attachments (e.g., `.pdf.exe`), computes `SHA-256` & `MD5` hashes, and automatically defangs all IOCs (`hxxps[:]//`, `[.]`, `[@]`).
- **Explainable NLP / Machine Learning Classifier** — Pure-Python **TF-IDF + Multinomial Naive Bayes** classifier (unigrams + bigrams, Laplace smoothing, zero external pip packages) supporting both English and Bahasa Melayu phishing lures, with per-token log-odds explanations and stratified holdout evaluation.
- **Threat Intelligence Enrichment & Confidence Scoring (`enrichment.py` + Web UI)** — Supports keyless live **DNS-over-HTTPS** (`A`, `MX`, `SPF`, `DMARC`), **RDAP domain age** (flags Newly Registered Domains ≤ 30 days), real **Web Crypto `SHA-256`** attachment hashing directly in the browser, **1-click SOC pivot chips** (VirusTotal, URLScan.io, AbuseIPDB, AlienVault OTX), plus optional **VirusTotal API v3** (`VT_API_KEY`) and **AbuseIPDB API v2** (`ABUSEIPDB_API_KEY`) integration on CLI/backend.
- **Hybrid Risk Scoring & MITRE ATT&CK Mapping** — Combines deterministic heuristic rules (`65%`) with NLP/ML probability (`35%`) and live TI boosts into a `0–100` risk score with a **Confidence Index**, maps indicators to MITRE ATT&CK (`T1566.001`, `T1566.002`, `T1036.007`, `T1656`, `T1598`), and outputs actionable containment checklists.
- **Multi-Format CLI & Interactive Dual-Mode Web UI**:
  - **Python CLI**: Terminal, JSON, SOC Markdown write-up, and standalone HTML reports, plus batch directory triage.
  - **Web Workbench (`web/`)**: Drag-and-drop `.eml` uploader, risk gauge, auth chips, defanged IOC copy-to-clipboard, report downloads, and built-in SOC Case Studies tab. Works both with the Python backend (`serve`) **and** standalone directly in any browser (or GitHub Pages).
- **SOC / Blue Team Case Studies & Detection Rules** — Includes 3 safe synthetic `.eml` samples (using RFC 2606 `.example` domains & RFC 5737 documentation IPs), complete analyst write-ups, a triage playbook, and defensive **YARA** & **Sigma** rules.

---

## Architecture

```mermaid
flowchart TD
    A[".eml File / Raw Email"] --> B["RFC 5322 Parser (parser.py)"]
    B --> C["Header & Auth Checker (SPF/DKIM/DMARC)"]
    B --> D["IOC Extractor & Defanger (URLs/IPs/Hashes)"]
    B --> E["TF-IDF + Naive Bayes NLP Classifier"]
    C --> F["Heuristic Risk Engine + MITRE ATT&CK"]
    D --> F
    F --> G["Hybrid Scoring Engine (analyzer.py)"]
    E --> G
    G --> H["CLI Reports (Terminal / JSON / Markdown / HTML)"]
    G --> I["Interactive Web Workbench (server.py + web/)"]
```

---

## Repository Structure

```text
Phishing-analysis/
├── .github/workflows/ci.yml           # Automated CI (Python 3.10–3.12 unittest + ML train + CLI smoke test)
├── data/phishing_dataset.csv          # Balanced synthetic English & Malay training dataset
├── docs/
│   ├── methodology.md                 # End-to-end SOC phishing triage playbook
│   ├── case-studies/
│   │   ├── case-01-credential-harvesting.md
│   │   ├── case-02-invoice-attachment-lure.md
│   │   └── case-03-benign-baseline.md
│   └── detection-rules/
│       ├── phishing_indicators.yar    # Defensive YARA rules for raw .eml triage
│       └── email_phishing_suspicious_attachment.yml  # Sigma rule for SEG logs
├── samples/                           # Safe synthetic educational .eml samples (RFC 2606 / RFC 5737)
│   ├── sample_01_credential_harvest.eml
│   ├── sample_02_malicious_invoice_attachment.eml
│   └── sample_03_legitimate_newsletter.eml
├── scripts/train_model.py             # Train, evaluate & export NLP/ML model JSON
├── src/phishing_analyzer/             # Zero-dependency Python 3.9+ package
├── tests/                             # Unit test suite (unittest)
└── web/                               # Dual-mode interactive Web UI (HTML/CSS/JS)
```

---

## Quick Start

### 1. Clone & Install (Zero External Dependencies)

Requires **Python 3.9+**. No third-party packages are required.

```bash
git clone https://github.com/acab7667/Phishing-analysis.git
cd Phishing-analysis
pip install -e .
```

*(You can also run directly without installing via `PYTHONPATH=src python -m phishing_analyzer ...`)*

### 2. Train & Evaluate the NLP/ML Model

```bash
python scripts/train_model.py
# Or via CLI:
phishing-analyzer train
```

This evaluates a stratified holdout split (Accuracy, Precision, Recall, F1, Confusion Matrix) and saves the serialized model to `models/phishing_nb_model.json`.

### 3. Analyze Emails via CLI

```bash
# Single .eml analysis (terminal output)
phishing-analyzer analyze samples/sample_01_credential_harvest.eml

# Enable live Threat Intelligence enrichment (DoH DNS + RDAP + optional VT / AbuseIPDB)
VT_API_KEY=your_key ABUSEIPDB_API_KEY=your_key phishing-analyzer analyze suspicious.eml --enrich

# Generate a full SOC Markdown write-up
phishing-analyzer analyze samples/sample_02_malicious_invoice_attachment.eml -f markdown -o report.md

# Generate JSON or standalone HTML report
phishing-analyzer analyze samples/sample_01_credential_harvest.eml -f json -o report.json
phishing-analyzer analyze samples/sample_01_credential_harvest.eml -f html -o report.html

# Batch triage an entire directory of .eml files
phishing-analyzer batch samples/
```

### 4. Launch the Interactive Web Workbench

```bash
phishing-analyzer serve --host 127.0.0.1 --port 8080
```

Then open **http://127.0.0.1:8080** in your browser.

> **Tip (No Python Required):** You can also open `web/index.html` directly in any modern browser (or enable GitHub Pages on `web/`) to run the workbench in **Standalone Browser Mode**.

### 5. Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

---

## SOC Documentation & Detection Engineering

- **Playbook:** [docs/methodology.md](docs/methodology.md)
- **Master Reporting & Escalation Summary:** [docs/reporting-and-escalation-summary.md](docs/reporting-and-escalation-summary.md)
- **Case Study 01 (Credential Harvesting & Anchor Spoofing):** [docs/case-studies/case-01-credential-harvesting.md](docs/case-studies/case-01-credential-harvesting.md)
- **Case Study 02 (BEC Invoice & Double-Extension Attachment):** [docs/case-studies/case-02-invoice-attachment-lure.md](docs/case-studies/case-02-invoice-attachment-lure.md)
- **Case Study 03 (Legitimate Authenticated Baseline):** [docs/case-studies/case-03-benign-baseline.md](docs/case-studies/case-03-benign-baseline.md)
- **YARA Rules:** [docs/detection-rules/phishing_indicators.yar](docs/detection-rules/phishing_indicators.yar)
- **Sigma Rule:** [docs/detection-rules/email_phishing_suspicious_attachment.yml](docs/detection-rules/email_phishing_suspicious_attachment.yml)

---

## Ethical Use & Safety Disclaimer

This repository is intended **strictly for defensive cybersecurity analysis, SOC training, detection engineering, and academic research**. All included email samples and datasets are synthetic educational examples using RFC 2606 documentation domains (`.example`) and RFC 5737 documentation IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), with harmless non-executable placeholder attachments.

## License

Released under the [MIT License](LICENSE).
