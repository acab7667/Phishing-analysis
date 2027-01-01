"""Unit tests for .eml parsing, authentication checks, IOC extraction, and hybrid analysis."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phishing_analyzer.analyzer import PhishingAnalyzer  # noqa: E402
from phishing_analyzer.ioc_extractor import defang_domain, defang_ip, defang_url  # noqa: E402


class TestPhishingAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.analyzer = PhishingAnalyzer(dataset_path=ROOT / "data" / "phishing_dataset.csv")
        cls.samples_dir = ROOT / "samples"

    def test_sample_01_credential_harvest_detected_as_critical(self) -> None:
        report = self.analyzer.analyze_file(self.samples_dir / "sample_01_credential_harvest.eml")
        self.assertGreaterEqual(report.risk_score, 75)
        self.assertEqual(report.verdict, "CONFIRMED PHISHING")
        self.assertEqual(report.authentication.spf, "fail")
        self.assertEqual(report.authentication.dmarc, "fail")
        self.assertFalse(report.authentication.reply_to_aligned)
        self.assertFalse(report.authentication.return_path_aligned)

        rule_ids = {f.rule_id for f in report.heuristics.findings}
        self.assertIn("AUTH_SPF_FAIL", rule_ids)
        self.assertIn("AUTH_DMARC_FAIL", rule_ids)
        self.assertIn("URL_ANCHOR_MISMATCH", rule_ids)
        self.assertIn("HDR_DISPLAY_NAME_SPOOF", rule_ids)

        defanged_urls = [u.defanged for u in report.iocs.urls]
        self.assertTrue(any("hxxp[:]//secure-login-verify[.]example" in u for u in defanged_urls))

    def test_sample_02_double_extension_attachment_detected(self) -> None:
        report = self.analyzer.analyze_file(self.samples_dir / "sample_02_malicious_invoice_attachment.eml")
        self.assertGreaterEqual(report.risk_score, 75)
        self.assertEqual(report.verdict, "CONFIRMED PHISHING")

        rule_ids = {f.rule_id for f in report.heuristics.findings}
        self.assertIn("ATT_DOUBLE_EXTENSION", rule_ids)
        self.assertIn("URL_SHORTENER", rule_ids)
        self.assertIn("HDR_REPLY_TO_MISMATCH", rule_ids)

        self.assertEqual(len(report.iocs.attachment_hashes), 1)
        att = report.iocs.attachment_hashes[0]
        self.assertEqual(att["filename"], "INV-2027-0842.pdf.exe")
        self.assertEqual(
            att["sha256"],
            "6fb74f5aa65cbf45361923eff246d6059f956a9fdc28b68cb494f01f8fb4a2af",
        )

    def test_sample_03_benign_baseline_low_risk(self) -> None:
        report = self.analyzer.analyze_file(self.samples_dir / "sample_03_legitimate_newsletter.eml")
        self.assertLess(report.risk_score, 25)
        self.assertEqual(report.verdict, "BENIGN")
        self.assertEqual(report.authentication.spf, "pass")
        self.assertEqual(report.authentication.dkim, "pass")
        self.assertEqual(report.authentication.dmarc, "pass")
        self.assertTrue(report.authentication.return_path_aligned)

    def test_defang_utilities(self) -> None:
        self.assertEqual(
            defang_url("https://secure.phish.example/login"),
            "hxxps[:]//secure[.]phish[.]example/login",
        )
        self.assertEqual(defang_domain("evil.example"), "evil[.]example")
        self.assertEqual(defang_ip("203.0.113.45"), "203[.]0[.]113[.]45")


if __name__ == "__main__":
    unittest.main()
