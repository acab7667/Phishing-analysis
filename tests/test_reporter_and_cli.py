"""Unit tests for report formatters and CLI commands."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phishing_analyzer.analyzer import PhishingAnalyzer  # noqa: E402
from phishing_analyzer.cli import main as cli_main  # noqa: E402
from phishing_analyzer.reporter import format_html, format_json, format_markdown, format_terminal  # noqa: E402


class TestReporterAndCli(unittest.TestCase):
    def test_all_report_formats_render(self) -> None:
        analyzer = PhishingAnalyzer(dataset_path=ROOT / "data" / "phishing_dataset.csv")
        report = analyzer.analyze_file(ROOT / "samples" / "sample_01_credential_harvest.eml")

        terminal_out = format_terminal(report)
        self.assertIn("CONFIRMED PHISHING", terminal_out)

        json_out = json.loads(format_json(report))
        self.assertEqual(json_out["verdict"], "CONFIRMED PHISHING")

        md_out = format_markdown(report)
        self.assertIn("## 4. Defanged Indicators of Compromise", md_out)
        self.assertIn("hxxp[:]//secure-login-verify[.]example", md_out)

        html_out = format_html(report)
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertIn("CONFIRMED PHISHING", html_out)

    def test_cli_train_analyze_and_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model_out = tmp_path / "trained_model.json"
            md_out = tmp_path / "sample1_report.md"
            batch_out = tmp_path / "batch.json"

            rc_train = cli_main([
                "train",
                "--dataset", str(ROOT / "data" / "phishing_dataset.csv"),
                "--output", str(model_out),
            ])
            self.assertEqual(rc_train, 0)
            self.assertTrue(model_out.is_file())

            rc_analyze = cli_main([
                "analyze",
                str(ROOT / "samples" / "sample_01_credential_harvest.eml"),
                "--format", "markdown",
                "--model", str(model_out),
                "--output", str(md_out),
            ])
            self.assertEqual(rc_analyze, 0)
            self.assertIn("SOC Phishing Analysis Report", md_out.read_text(encoding="utf-8"))

            rc_batch = cli_main([
                "batch",
                str(ROOT / "samples"),
                "--format", "json",
                "--model", str(model_out),
                "--output", str(batch_out),
            ])
            self.assertEqual(rc_batch, 0)
            batch_data = json.loads(batch_out.read_text(encoding="utf-8"))
            self.assertEqual(len(batch_data), 3)


if __name__ == "__main__":
    unittest.main()
