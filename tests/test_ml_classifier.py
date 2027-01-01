"""Unit tests for the TF-IDF + Multinomial Naive Bayes NLP phishing classifier."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phishing_analyzer.ml_classifier import PhishingNaiveBayes, evaluate_model, load_dataset_csv  # noqa: E402


class TestMlClassifier(unittest.TestCase):
    def test_dataset_loads_and_evaluates_with_high_accuracy(self) -> None:
        texts, labels = load_dataset_csv(ROOT / "data" / "phishing_dataset.csv")
        self.assertGreaterEqual(len(texts), 60)
        self.assertIn("phishing", labels)
        self.assertIn("benign", labels)

        model, metrics = evaluate_model(texts, labels, test_ratio=0.25, seed=42)
        self.assertGreaterEqual(metrics.accuracy, 0.85)
        self.assertGreaterEqual(metrics.f1_score, 0.85)

        phish_pred = model.predict(
            "URGENT: Verify your account password immediately before suspension within 24 hours."
        )
        self.assertEqual(phish_pred.label, "phishing")
        self.assertGreater(phish_pred.phishing_probability, 0.7)

        benign_pred = model.predict(
            "Weekly engineering sprint notes, pull request review checklist, and conference agenda."
        )
        self.assertEqual(benign_pred.label, "benign")
        self.assertLess(benign_pred.phishing_probability, 0.35)

    def test_model_save_and_load_roundtrip(self) -> None:
        texts, labels = load_dataset_csv(ROOT / "data" / "phishing_dataset.csv")
        model = PhishingNaiveBayes().fit(texts, labels)
        sample_text = "Final notice overdue invoice wire transfer bank details immediately"
        expected = model.predict(sample_text).phishing_probability

        with tempfile.TemporaryDirectory() as tmp:
            model_file = Path(tmp) / "model.json"
            model.save(model_file)
            reloaded = PhishingNaiveBayes.load(model_file)
            actual = reloaded.predict(sample_text).phishing_probability
            self.assertAlmostEqual(expected, actual, places=6)


if __name__ == "__main__":
    unittest.main()
