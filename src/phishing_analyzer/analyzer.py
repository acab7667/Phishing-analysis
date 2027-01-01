"""Hybrid phishing email analyzer combining heuristics and NLP/ML classification."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from .auth_checker import AuthAnalysis, analyze_authentication
from .heuristics import HeuristicResult, evaluate_heuristics
from .ioc_extractor import IocCollection, extract_iocs
from .ml_classifier import MlPrediction, PhishingNaiveBayes, load_dataset_csv
from .parser import ParsedEmail, parse_eml_bytes, parse_eml_file

PACKAGE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_MODEL_PATH = PACKAGE_ROOT / "models" / "phishing_nb_model.json"
DEFAULT_DATASET_PATH = PACKAGE_ROOT / "data" / "phishing_dataset.csv"


def classify_verdict(score: int) -> tuple[str, str]:
    """Map numeric risk score (0-100) to SOC verdict and severity level."""
    if score >= 75:
        return "CONFIRMED PHISHING", "Critical"
    if score >= 50:
        return "LIKELY PHISHING", "High"
    if score >= 25:
        return "SUSPICIOUS", "Medium"
    return "BENIGN", "Low"


@dataclass
class AnalysisReport:
    """Complete phishing analysis result for a single email."""

    analyzed_at: str
    source_name: str
    risk_score: int
    verdict: str
    severity: str
    heuristic_score: int
    ml_score: int
    email_metadata: Dict[str, object]
    authentication: AuthAnalysis
    iocs: IocCollection
    heuristics: HeuristicResult
    ml_prediction: MlPrediction

    def to_dict(self) -> Dict[str, object]:
        return {
            "analyzed_at": self.analyzed_at,
            "source_name": self.source_name,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "severity": self.severity,
            "score_breakdown": {
                "heuristic_score": self.heuristic_score,
                "ml_score": self.ml_score,
                "hybrid_formula": "round(0.65 * heuristic_score + 0.35 * ml_score)",
            },
            "email_metadata": self.email_metadata,
            "authentication": self.authentication.to_dict(),
            "iocs": self.iocs.to_dict(),
            "heuristics": self.heuristics.to_dict(),
            "ml_prediction": self.ml_prediction.to_dict(),
        }


class PhishingAnalyzer:
    """End-to-end phishing email analysis engine."""

    def __init__(
        self,
        model: Optional[PhishingNaiveBayes] = None,
        model_path: Optional[str | Path] = None,
        dataset_path: Optional[str | Path] = None,
    ) -> None:
        self.model = model or self._load_or_train_model(model_path, dataset_path)

    @staticmethod
    def _load_or_train_model(
        model_path: Optional[str | Path],
        dataset_path: Optional[str | Path],
    ) -> PhishingNaiveBayes:
        resolved_model = Path(model_path) if model_path else DEFAULT_MODEL_PATH
        if resolved_model.exists():
            return PhishingNaiveBayes.load(resolved_model)

        resolved_data = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
        if resolved_data.exists():
            texts, labels = load_dataset_csv(resolved_data)
            return PhishingNaiveBayes().fit(texts, labels)

        # Minimal fallback so analyzer never crashes even if invoked outside repo root
        fallback_texts = [
            "Urgent verify your account password immediately before suspension",
            "Overdue invoice attached open pdf exe confirm wire transfer bank details",
            "Weekly engineering newsletter product release notes team meeting agenda",
            "Your monthly cloud receipt invoice paid thank you for subscribing",
        ]
        fallback_labels = ["phishing", "phishing", "benign", "benign"]
        return PhishingNaiveBayes().fit(fallback_texts, fallback_labels)

    def analyze_parsed(self, parsed: ParsedEmail) -> AnalysisReport:
        """Analyze a pre-parsed email object."""
        auth = analyze_authentication(parsed)
        iocs = extract_iocs(parsed)
        heuristics = evaluate_heuristics(parsed, auth, iocs)
        ml_pred = self.model.predict(parsed.combined_text)

        ml_score = int(round(ml_pred.phishing_probability * 100))
        hybrid_score = int(round(0.65 * heuristics.score + 0.35 * ml_score))

        # Preserve critical heuristic override (e.g., double-extension executable + auth fail)
        if heuristics.score >= 80:
            hybrid_score = max(hybrid_score, heuristics.score)

        # Prevent false-positive escalation when auth fully passes and heuristics are very low
        if (
            auth.spf == "pass"
            and auth.dkim == "pass"
            and auth.dmarc == "pass"
            and heuristics.score <= 10
        ):
            hybrid_score = min(hybrid_score, 22)

        hybrid_score = max(0, min(100, hybrid_score))
        verdict, severity = classify_verdict(hybrid_score)

        metadata: Dict[str, object] = {
            "subject": parsed.subject,
            "from": parsed.sender_raw,
            "from_address": parsed.sender_address,
            "to": parsed.to_raw,
            "date": parsed.date,
            "message_id": parsed.message_id,
            "reply_to": parsed.reply_to_raw,
            "return_path": parsed.return_path_raw,
            "attachments": [att.to_dict() for att in parsed.attachments],
        }

        return AnalysisReport(
            analyzed_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            source_name=parsed.source_name,
            risk_score=hybrid_score,
            verdict=verdict,
            severity=severity,
            heuristic_score=heuristics.score,
            ml_score=ml_score,
            email_metadata=metadata,
            authentication=auth,
            iocs=iocs,
            heuristics=heuristics,
            ml_prediction=ml_pred,
        )

    def analyze_bytes(self, raw_bytes: bytes, source_name: str = "input.eml") -> AnalysisReport:
        """Analyze raw `.eml` bytes."""
        parsed = parse_eml_bytes(raw_bytes, source_name=source_name)
        return self.analyze_parsed(parsed)

    def analyze_file(self, path: str | Path) -> AnalysisReport:
        """Analyze an `.eml` file from disk."""
        parsed = parse_eml_file(path)
        return self.analyze_parsed(parsed)


def analyze_eml_bytes(raw_bytes: bytes, source_name: str = "input.eml") -> AnalysisReport:
    """Convenience function to analyze raw `.eml` bytes with the default analyzer."""
    return PhishingAnalyzer().analyze_bytes(raw_bytes, source_name=source_name)


def analyze_eml_file(path: str | Path) -> AnalysisReport:
    """Convenience function to analyze an `.eml` file with the default analyzer."""
    return PhishingAnalyzer().analyze_file(path)
