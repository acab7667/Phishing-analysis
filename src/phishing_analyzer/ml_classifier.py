"""Zero-dependency TF-IDF + Multinomial Naive Bayes NLP phishing classifier.

Uses unigram + bigram tokenization, sublinear TF-IDF weighting, and Laplace
smoothing so the model trains, evaluates, and runs inference anywhere Python 3.9+
is available without requiring external binary ML packages.
"""

from __future__ import annotations

import csv
import json
import math
import random
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,}")

STOP_WORDS = {
    "the", "and", "for", "that", "with", "this", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "your", "our", "all", "can",
    "will", "been", "they", "their", "them", "its", "into", "about", "there",
    "what", "when", "which", "who", "how", "out", "use", "any", "also", "more",
    "dan", "yang", "untuk", "dengan", "dari", "pada", "ini", "itu", "atau",
}


def tokenize(text: str) -> List[str]:
    """Tokenize email text into lowercase unigrams and bigrams."""
    raw_tokens = [
        tok.lower()
        for tok in TOKEN_RE.findall(text or "")
        if len(tok) >= 2 and tok.lower() not in STOP_WORDS and not tok.isdigit()
    ]
    bigrams = [f"{raw_tokens[i]} {raw_tokens[i + 1]}" for i in range(len(raw_tokens) - 1)]
    return raw_tokens + bigrams


@dataclass
class MlPrediction:
    """Output of the NLP/ML classifier with explainable token contributions."""

    label: str
    phishing_probability: float
    benign_probability: float
    top_phishing_tokens: List[Dict[str, object]] = field(default_factory=list)
    top_benign_tokens: List[Dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "label": self.label,
            "phishing_probability": round(self.phishing_probability, 4),
            "benign_probability": round(self.benign_probability, 4),
            "top_phishing_tokens": self.top_phishing_tokens,
            "top_benign_tokens": self.top_benign_tokens,
        }


@dataclass
class EvaluationMetrics:
    """Binary classification evaluation report."""

    accuracy: float
    precision: float
    recall: float
    f1_score: float
    true_positives: int
    true_negatives: int
    false_positives: int
    false_negatives: int
    total_samples: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "confusion_matrix": {
                "tp": self.true_positives,
                "tn": self.true_negatives,
                "fp": self.false_positives,
                "fn": self.false_negatives,
            },
            "total_samples": self.total_samples,
        }


class PhishingNaiveBayes:
    """Multinomial Naive Bayes classifier with TF-IDF feature weighting."""

    def __init__(self, alpha: float = 1.0, max_features: int = 3000) -> None:
        self.alpha = alpha
        self.max_features = max_features
        self.idf: Dict[str, float] = {}
        self.log_prior: Dict[str, float] = {"phishing": math.log(0.5), "benign": math.log(0.5)}
        self.log_likelihood: Dict[str, Dict[str, float]] = {"phishing": {}, "benign": {}}
        self.default_log_likelihood: Dict[str, float] = {"phishing": -10.0, "benign": -10.0}
        self.trained_samples: int = 0
        self.class_counts: Dict[str, int] = {"phishing": 0, "benign": 0}

    def fit(self, texts: Sequence[str], labels: Sequence[str]) -> "PhishingNaiveBayes":
        """Train classifier on labeled email texts ('phishing' or 'benign')."""
        if len(texts) != len(labels) or not texts:
            raise ValueError("texts and labels must be non-empty sequences of equal length.")

        tokenized_docs = [tokenize(t) for t in texts]
        n_docs = len(tokenized_docs)

        doc_freq: Counter[str] = Counter()
        for tokens in tokenized_docs:
            for tok in set(tokens):
                doc_freq[tok] += 1

        # Select top vocabulary by document frequency
        most_common = doc_freq.most_common(self.max_features)
        vocab = {tok for tok, _ in most_common}
        self.idf = {
            tok: math.log((1.0 + n_docs) / (1.0 + df)) + 1.0
            for tok, df in most_common
        }

        class_doc_counts: Counter[str] = Counter()
        class_tfidf_sums: Dict[str, Dict[str, float]] = {"phishing": {}, "benign": {}}
        class_total_weight: Dict[str, float] = {"phishing": 0.0, "benign": 0.0}

        for tokens, raw_label in zip(tokenized_docs, labels):
            label = "phishing" if str(raw_label).strip().lower() in {"1", "phishing", "spam", "malicious"} else "benign"
            class_doc_counts[label] += 1
            tf = Counter(tok for tok in tokens if tok in vocab)
            for tok, count in tf.items():
                weight = (1.0 + math.log(count)) * self.idf[tok]
                class_tfidf_sums[label][tok] = class_tfidf_sums[label].get(tok, 0.0) + weight
                class_total_weight[label] += weight

        vocab_size = max(1, len(vocab))
        self.trained_samples = n_docs
        self.class_counts = {
            "phishing": class_doc_counts["phishing"],
            "benign": class_doc_counts["benign"],
        }

        for cls in ("phishing", "benign"):
            self.log_prior[cls] = math.log((class_doc_counts[cls] + 1.0) / (n_docs + 2.0))
            denom = class_total_weight[cls] + self.alpha * vocab_size
            self.default_log_likelihood[cls] = math.log(self.alpha / denom)
            self.log_likelihood[cls] = {
                tok: math.log((class_tfidf_sums[cls].get(tok, 0.0) + self.alpha) / denom)
                for tok in vocab
            }

        return self

    def predict(self, text: str) -> MlPrediction:
        """Predict phishing probability and top contributing tokens for input text."""
        tokens = tokenize(text)
        tf = Counter(tok for tok in tokens if tok in self.idf)

        score_phish = self.log_prior["phishing"]
        score_benign = self.log_prior["benign"]

        token_deltas: List[Tuple[str, float]] = []
        for tok, count in tf.items():
            tfidf_w = (1.0 + math.log(count)) * self.idf[tok]
            ll_phish = self.log_likelihood["phishing"].get(tok, self.default_log_likelihood["phishing"])
            ll_benign = self.log_likelihood["benign"].get(tok, self.default_log_likelihood["benign"])
            score_phish += tfidf_w * ll_phish
            score_benign += tfidf_w * ll_benign
            token_deltas.append((tok, tfidf_w * (ll_phish - ll_benign)))

        # Numerically stable softmax
        max_score = max(score_phish, score_benign)
        exp_phish = math.exp(score_phish - max_score)
        exp_benign = math.exp(score_benign - max_score)
        total = exp_phish + exp_benign
        p_phish = exp_phish / total if total else 0.5
        p_benign = exp_benign / total if total else 0.5

        token_deltas.sort(key=lambda item: item[1], reverse=True)
        top_phish = [
            {"token": tok, "log_odds_impact": round(delta, 3)}
            for tok, delta in token_deltas[:6]
            if delta > 0.05
        ]
        top_benign = [
            {"token": tok, "log_odds_impact": round(delta, 3)}
            for tok, delta in reversed(token_deltas[-6:])
            if delta < -0.05
        ]

        return MlPrediction(
            label="phishing" if p_phish >= 0.5 else "benign",
            phishing_probability=p_phish,
            benign_probability=p_benign,
            top_phishing_tokens=top_phish,
            top_benign_tokens=top_benign,
        )

    def to_dict(self) -> Dict[str, object]:
        """Serialize trained model parameters to a JSON-compatible dictionary."""
        return {
            "model_type": "tfidf_multinomial_naive_bayes",
            "alpha": self.alpha,
            "max_features": self.max_features,
            "trained_samples": self.trained_samples,
            "class_counts": self.class_counts,
            "log_prior": self.log_prior,
            "default_log_likelihood": self.default_log_likelihood,
            "idf": self.idf,
            "log_likelihood": self.log_likelihood,
        }

    def save(self, path: str | Path) -> None:
        """Save trained model to JSON."""
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "PhishingNaiveBayes":
        """Reconstruct a trained model from serialized JSON dictionary."""
        model = cls(
            alpha=float(payload.get("alpha", 1.0)),
            max_features=int(payload.get("max_features", 3000)),
        )
        model.trained_samples = int(payload.get("trained_samples", 0))
        model.class_counts = dict(payload.get("class_counts", {"phishing": 0, "benign": 0}))
        model.log_prior = dict(payload["log_prior"])
        model.default_log_likelihood = dict(payload["default_log_likelihood"])
        model.idf = dict(payload["idf"])
        model.log_likelihood = {
            "phishing": dict(payload["log_likelihood"]["phishing"]),
            "benign": dict(payload["log_likelihood"]["benign"]),
        }
        return model

    @classmethod
    def load(cls, path: str | Path) -> "PhishingNaiveBayes":
        """Load trained model from JSON file."""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(payload)


def load_dataset_csv(csv_path: str | Path) -> Tuple[List[str], List[str]]:
    """Load subject + body text and labels from a CSV dataset."""
    texts: List[str] = []
    labels: List[str] = []
    with Path(csv_path).open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            subject = (row.get("subject") or "").strip()
            body = (row.get("body") or row.get("text") or "").strip()
            label = (row.get("label") or "").strip().lower()
            if label in {"phishing", "benign", "1", "0"} and (subject or body):
                texts.append(f"{subject}\n{body}".strip())
                labels.append("phishing" if label in {"phishing", "1"} else "benign")
    return texts, labels


def evaluate_model(
    texts: Sequence[str],
    labels: Sequence[str],
    test_ratio: float = 0.25,
    seed: int = 42,
) -> Tuple[PhishingNaiveBayes, EvaluationMetrics]:
    """Perform stratified train/test split and return trained model + metrics."""
    phish_idx = [i for i, lbl in enumerate(labels) if lbl == "phishing"]
    benign_idx = [i for i, lbl in enumerate(labels) if lbl == "benign"]

    rng = random.Random(seed)
    rng.shuffle(phish_idx)
    rng.shuffle(benign_idx)

    n_phish_test = max(1, int(len(phish_idx) * test_ratio))
    n_benign_test = max(1, int(len(benign_idx) * test_ratio))

    test_indices = set(phish_idx[:n_phish_test] + benign_idx[:n_benign_test])
    train_texts = [texts[i] for i in range(len(texts)) if i not in test_indices]
    train_labels = [labels[i] for i in range(len(labels)) if i not in test_indices]
    test_texts = [texts[i] for i in test_indices]
    test_labels = [labels[i] for i in test_indices]

    model = PhishingNaiveBayes().fit(train_texts, train_labels)

    tp = tn = fp = fn = 0
    for text, true_lbl in zip(test_texts, test_labels):
        pred = model.predict(text).label
        if pred == "phishing" and true_lbl == "phishing":
            tp += 1
        elif pred == "benign" and true_lbl == "benign":
            tn += 1
        elif pred == "phishing" and true_lbl == "benign":
            fp += 1
        else:
            fn += 1

    total = len(test_texts)
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    # Refit on full dataset for deployment after computing holdout metrics
    full_model = PhishingNaiveBayes().fit(texts, labels)
    metrics = EvaluationMetrics(
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1,
        true_positives=tp,
        true_negatives=tn,
        false_positives=fp,
        false_negatives=fn,
        total_samples=total,
    )
    return full_model, metrics
