"""Hybrid phishing email analyzer combining heuristics and NLP/ML classification."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from .auth_checker import AuthAnalysis, analyze_authentication
from .enrichment import EnrichmentReport, enrich_iocs
from .heuristics import Finding, HeuristicResult, evaluate_heuristics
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
    enrichment: EnrichmentReport
    confidence_score: int
    confidence_label: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "analyzed_at": self.analyzed_at,
            "source_name": self.source_name,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "severity": self.severity,
            "confidence": {
                "score": self.confidence_score,
                "label": self.confidence_label,
            },
            "score_breakdown": {
                "heuristic_score": self.heuristic_score,
                "ml_score": self.ml_score,
                "enrichment_boost": self.enrichment.risk_boost,
                "hybrid_formula": "min(100, round(0.65 * heuristic_score + 0.35 * ml_score) + enrichment_boost)",
            },
            "email_metadata": self.email_metadata,
            "authentication": self.authentication.to_dict(),
            "iocs": self.iocs.to_dict(),
            "heuristics": self.heuristics.to_dict(),
            "ml_prediction": self.ml_prediction.to_dict(),
            "enrichment": self.enrichment.to_dict(),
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

    def analyze_parsed(
        self,
        parsed: ParsedEmail,
        enrich: bool = False,
        excluded_domains: Optional[list[str]] = None,
    ) -> AnalysisReport:
        """Analyze a pre-parsed email object with optional live TI enrichment."""
        auth = analyze_authentication(parsed)
        iocs = extract_iocs(parsed)
        heuristics = evaluate_heuristics(parsed, auth, iocs)
        ml_pred = self.model.predict(parsed.combined_text)
        enrichment = enrich_iocs(iocs, enable_live=enrich, excluded_domains=excluded_domains)

        # Merge any live enrichment findings into heuristic findings list
        for ef in enrichment.additional_findings:
            heuristics.findings.append(
                Finding(
                    rule_id=str(ef["rule_id"]),
                    category=str(ef["category"]),
                    severity=str(ef["severity"]),
                    weight=int(ef["weight"]),
                    description=str(ef["description"]),
                    evidence=str(ef.get("evidence", "")),
                )
            )

        ml_score = int(round(ml_pred.phishing_probability * 100))
        hybrid_score = int(round(0.65 * heuristics.score + 0.35 * ml_score)) + enrichment.risk_boost

        # Preserve critical heuristic override (e.g., double-extension executable + auth fail)
        if heuristics.score >= 80:
            hybrid_score = max(hybrid_score, heuristics.score)

        # Prevent false-positive escalation when auth fully passes and heuristics + TI are clean
        if (
            auth.spf == "pass"
            and auth.dkim == "pass"
            and auth.dmarc == "pass"
            and heuristics.score <= 10
            and enrichment.risk_boost == 0
        ):
            hybrid_score = min(hybrid_score, 22)

        hybrid_score = max(0, min(100, hybrid_score))
        verdict, severity = classify_verdict(hybrid_score)

        # Compute telemetry confidence score based on available signals & engine agreement
        confidence = 62
        if auth.spf != "none" or auth.dmarc != "none" or auth.dkim != "none":
            confidence += 12
        if len(parsed.combined_text) >= 40:
            confidence += 6
        if enrichment.enabled:
            confidence += 10
            if "VirusTotal v3" in enrichment.engines_active:
                confidence += 5
            if "AbuseIPDB v2" in enrichment.engines_active:
                confidence += 5
        # Agreement bonus between heuristics and ML
        if (heuristics.score >= 50 and ml_score >= 50) or (heuristics.score <= 20 and ml_score <= 40):
            confidence += 8
        confidence = max(40, min(99, confidence))
        confidence_label = "High" if confidence >= 80 else ("Medium" if confidence >= 65 else "Moderate")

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
            enrichment=enrichment,
            confidence_score=confidence,
            confidence_label=confidence_label,
        )

    def analyze_bytes(
        self,
        raw_bytes: bytes,
        source_name: str = "input.eml",
        enrich: bool = False,
        excluded_domains: Optional[list[str]] = None,
    ) -> AnalysisReport:
        """Analyze raw `.eml` bytes."""
        parsed = parse_eml_bytes(raw_bytes, source_name=source_name)
        return self.analyze_parsed(parsed, enrich=enrich, excluded_domains=excluded_domains)

    def analyze_file(
        self,
        path: str | Path,
        enrich: bool = False,
        excluded_domains: Optional[list[str]] = None,
    ) -> AnalysisReport:
        """Analyze an `.eml` file from disk."""
        parsed = parse_eml_file(path)
        return self.analyze_parsed(parsed, enrich=enrich, excluded_domains=excluded_domains)


def analyze_eml_bytes(raw_bytes: bytes, source_name: str = "input.eml", enrich: bool = False) -> AnalysisReport:
    """Convenience function to analyze raw `.eml` bytes with the default analyzer."""
    return PhishingAnalyzer().analyze_bytes(raw_bytes, source_name=source_name, enrich=enrich)


def analyze_eml_file(path: str | Path, enrich: bool = False) -> AnalysisReport:
    """Convenience function to analyze an `.eml` file with the default analyzer."""
    return PhishingAnalyzer().analyze_file(path, enrich=enrich)
