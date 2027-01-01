"""Phishing Email Analysis Toolkit.

Defensive cybersecurity toolkit for analyzing suspicious `.eml` emails,
inspecting SPF/DKIM/DMARC authentication, extracting and defanging IOCs,
running NLP/ML phishing classification, and generating SOC reports.
"""

from .analyzer import AnalysisReport, PhishingAnalyzer, analyze_eml_bytes, analyze_eml_file
from .ml_classifier import PhishingNaiveBayes

__version__ = "1.0.0"

__all__ = [
    "AnalysisReport",
    "PhishingAnalyzer",
    "PhishingNaiveBayes",
    "analyze_eml_bytes",
    "analyze_eml_file",
    "__version__",
]
