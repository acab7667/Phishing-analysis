# SOC Case Study 03 — Legitimate Authenticated Email (Benign Baseline)

> **Purpose:** Comparing phishing samples against a clean, properly authenticated email baseline helps SOC analysts calibrate detection thresholds and verify low false-positive rates.

## 1. Executive Summary

| Field | Value |
| :--- | :--- |
| **Sample File** | `samples/sample_03_legitimate_newsletter.eml` |
| **Verdict** | **BENIGN** |
| **Severity** | **Low** |
| **Authentication** | `SPF=PASS`, `DKIM=PASS`, `DMARC=PASS` |

This sample represents a routine weekly engineering newsletter from `acme-corp[.]example`. All email authentication controls pass with strict domain alignment, links use HTTPS pointing to the same organizational domain (`docs.acme-corp.example`), there are no risky attachments, and the language contains no urgency or credential-harvesting cues.

## 2. Verification Checklist

| Check | Result | Notes |
| :--- | :--- | :--- |
| **SPF / DKIM / DMARC** | All `PASS` | Full cryptographic and DNS authorization |
| **Domain Alignment** | Aligned | `From`, `Return-Path`, and `DKIM d=` all match `acme-corp.example` |
| **Reply-To Redirect** | None | No external reply-to override |
| **Links** | Clean HTTPS | `docs.acme-corp.example` belongs to sender's organizational domain |
| **Attachments** | None | Zero attachment risk |
| **NLP/ML Classifier** | Benign | Informational engineering vocabulary (`digest`, `changelog`, `agenda`, `release`) |

## 3. Analyst Takeaway

Even when an email passes SPF/DKIM/DMARC, analysts should still inspect content and links in case of a **compromised legitimate account (BEC)**. Here, both technical authentication and behavioral/NLP signals align consistently with benign communication, justifying closure as **False Positive / Benign**.
