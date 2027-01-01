"""Unit tests for Threat Intelligence enrichment (DoH, RDAP, VirusTotal, AbuseIPDB, Pivots)."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phishing_analyzer.enrichment import (  # noqa: E402
    build_pivot_links,
    enrich_iocs,
    is_reserved_documentation_domain,
    is_reserved_documentation_ip,
)
from phishing_analyzer.ioc_extractor import IocCollection  # noqa: E402


class TestEnrichment(unittest.TestCase):
    def test_reserved_documentation_detection(self) -> None:
        self.assertTrue(is_reserved_documentation_domain("mail-notice.example"))
        self.assertTrue(is_reserved_documentation_domain("example.com"))
        self.assertFalse(is_reserved_documentation_domain("contoso.org"))

        self.assertTrue(is_reserved_documentation_ip("203.0.113.45"))
        self.assertTrue(is_reserved_documentation_ip("198.51.100.42"))
        self.assertTrue(is_reserved_documentation_ip("192.168.1.10"))
        self.assertFalse(is_reserved_documentation_ip("8.8.8.8"))

    def test_pivot_links_generated(self) -> None:
        iocs = IocCollection(
            domains=["phish-target.org"],
            ips=["1.1.1.1"],
            attachment_hashes=[{"filename": "doc.pdf.exe", "sha256": "a" * 64, "md5": "b" * 32}],
        )
        pivots = build_pivot_links(iocs)
        self.assertEqual(len(pivots["domains"]), 1)
        self.assertIn("virustotal.com/gui/domain/phish-target.org", pivots["domains"][0]["virustotal"])
        self.assertIn("abuseipdb.com/check/1.1.1.1", pivots["ips"][0]["abuseipdb"])
        self.assertIn("virustotal.com/gui/file/" + "a" * 64, pivots["hashes"][0]["virustotal"])

    def test_mocked_live_enrichment_detects_nrd_vt_and_abuseipdb(self) -> None:
        recent_iso = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def mock_fetcher(url: str, headers: Dict[str, str], timeout: float) -> Optional[Dict[str, object]]:
            if "dns.google/resolve" in url and "type=A" in url:
                return {"Answer": [{"data": "93.184.216.34"}]}
            if "dns.google/resolve" in url and "type=MX" in url:
                return {"Answer": [{"data": "10 mail.fresh-phish.org."}]}
            if "dns.google/resolve" in url and "_dmarc" in url:
                return {}  # Missing DMARC record
            if "dns.google/resolve" in url and "type=TXT" in url:
                return {"Answer": [{"data": '"v=spf1 ~all"'}]}
            if "rdap.org/domain/" in url:
                return {"events": [{"eventAction": "registration", "eventDate": recent_iso}]}
            if "virustotal.com/api/v3/domains/" in url:
                return {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 2, "harmless": 50, "undetected": 10}}}}
            if "virustotal.com/api/v3/ip_addresses/" in url:
                return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10}}}}
            if "virustotal.com/api/v3/files/" in url:
                return {"data": {"attributes": {"last_analysis_stats": {"malicious": 18, "suspicious": 1, "harmless": 0, "undetected": 40}}}}
            if "api.abuseipdb.com/api/v2/check" in url:
                return {"data": {"abuseConfidenceScore": 87, "totalReports": 42, "countryCode": "US", "isp": "Mock Cloud", "usageType": "Data Center"}}
            return None

        iocs = IocCollection(
            domains=["fresh-phish.org", "synthetic.example"],
            ips=["93.184.216.34", "203.0.113.45"],
            attachment_hashes=[{"filename": "inv.pdf.exe", "sha256": "c" * 64, "md5": "d" * 32}],
        )

        report = enrich_iocs(
            iocs,
            enable_live=True,
            vt_api_key="test-vt-key",
            abuseipdb_api_key="test-abuse-key",
            fetcher=mock_fetcher,
        )

        self.assertTrue(report.enabled)
        self.assertIn("VirusTotal v3", report.engines_active)
        self.assertIn("AbuseIPDB v2", report.engines_active)
        self.assertEqual(len(report.domains), 2)
        self.assertEqual(report.domains[0]["status"], "enriched")
        self.assertTrue(report.domains[0]["newly_registered"])
        self.assertEqual(report.domains[1]["status"], "reserved_documentation")

        rule_ids = {f["rule_id"] for f in report.additional_findings}
        self.assertIn("ENRICH_NEWLY_REGISTERED_DOMAIN", rule_ids)
        self.assertIn("ENRICH_MISSING_DMARC_DNS", rule_ids)
        self.assertIn("ENRICH_VT_MALICIOUS_DOMAIN", rule_ids)
        self.assertIn("ENRICH_VT_MALICIOUS_FILE", rule_ids)
        self.assertIn("ENRICH_ABUSEIPDB_HIGH_RISK", rule_ids)
        self.assertGreater(report.risk_boost, 0)

    def test_excluded_internal_domain_triggers_zero_external_calls(self) -> None:
        calls = []

        def tracking_fetcher(url: str, headers: Dict[str, str], timeout: float) -> Optional[Dict[str, object]]:
            calls.append(url)
            return None

        iocs = IocCollection(domains=["corp.secret-company.my", "secret-company.my"])
        report = enrich_iocs(
            iocs,
            enable_live=True,
            vt_api_key="test-vt-key",
            fetcher=tracking_fetcher,
            excluded_domains=["secret-company.my"],
        )

        self.assertEqual(calls, [])
        self.assertEqual(len(report.domains), 2)
        self.assertTrue(all(d["status"] == "excluded_internal" for d in report.domains))


if __name__ == "__main__":
    unittest.main()
