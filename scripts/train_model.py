#!/usr/bin/env python3
"""Train and evaluate the NLP/ML phishing classifier from data/phishing_dataset.csv."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from phishing_analyzer.ml_classifier import evaluate_model, load_dataset_csv  # noqa: E402


def main() -> int:
    dataset_path = ROOT / "data" / "phishing_dataset.csv"
    model_path = ROOT / "models" / "phishing_nb_model.json"

    texts, labels = load_dataset_csv(dataset_path)
    model, metrics = evaluate_model(texts, labels, test_ratio=0.25, seed=42)
    model.save(model_path)

    print("Trained TF-IDF + Multinomial Naive Bayes phishing classifier:")
    print(json.dumps({
        "dataset": str(dataset_path.relative_to(ROOT)),
        "model_output": str(model_path.relative_to(ROOT)),
        "total_samples": len(texts),
        "class_counts": model.class_counts,
        "vocabulary_size": len(model.idf),
        "holdout_evaluation": metrics.to_dict(),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
