"""Command-line interface for the Phishing Analysis Toolkit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .analyzer import DEFAULT_DATASET_PATH, DEFAULT_MODEL_PATH, PhishingAnalyzer
from .ml_classifier import evaluate_model, load_dataset_csv
from .reporter import format_escalation_brief, format_html, format_json, format_markdown, format_terminal
from .server import run_server


def _render_report(report, fmt: str) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "html":
        return format_html(report)
    if fmt == "escalation":
        return format_escalation_brief(report)
    return format_terminal(report)


def _cmd_analyze(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.is_file():
        print(f"Error: file not found: {target}", file=sys.stderr)
        return 1

    raw_ex = getattr(args, "exclude_domain", None) or []
    excluded_domains = [d.strip() for item in raw_ex for d in item.split(",") if d.strip()]
    analyzer = PhishingAnalyzer(model_path=args.model)
    report = analyzer.analyze_file(
        target,
        enrich=bool(getattr(args, "enrich", False)),
        excluded_domains=excluded_domains,
    )
    output = _render_report(report, args.format)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
        print(f"Report written to {out_path}")
    else:
        print(output)
    return 0


def _cmd_batch(args: argparse.Namespace) -> int:
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"Error: directory not found: {directory}", file=sys.stderr)
        return 1

    eml_files = sorted(directory.glob("*.eml"))
    if not eml_files:
        print(f"No .eml files found in {directory}", file=sys.stderr)
        return 1

    analyzer = PhishingAnalyzer(model_path=args.model)
    reports = [analyzer.analyze_file(path) for path in eml_files]

    if args.format == "json":
        payload = json.dumps([r.to_dict() for r in reports], indent=2)
    else:
        rows = [
            f"{'File':<42} {'Score':>5}  {'Severity':<10} {'Verdict':<20} {'SPF/DKIM/DMARC'}",
            "-" * 98,
        ]
        for r in reports:
            auth = r.authentication
            auth_str = f"{auth.spf}/{auth.dkim}/{auth.dmarc}"
            rows.append(
                f"{r.source_name:<42} {r.risk_score:>5}  {r.severity:<10} {r.verdict:<20} {auth_str}"
            )
        payload = "\n".join(rows)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Batch summary written to {out_path}")
    else:
        print(payload)
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    dataset_path = Path(args.dataset)
    if not dataset_path.is_file():
        print(f"Error: dataset CSV not found: {dataset_path}", file=sys.stderr)
        return 1

    texts, labels = load_dataset_csv(dataset_path)
    model, metrics = evaluate_model(texts, labels, test_ratio=args.test_ratio, seed=args.seed)
    output_path = Path(args.output)
    model.save(output_path)

    print("Model training & holdout evaluation complete:")
    print(json.dumps({
        "dataset": str(dataset_path),
        "saved_model": str(output_path),
        "total_dataset_rows": len(texts),
        "vocabulary_size": len(model.idf),
        "holdout_metrics": metrics.to_dict(),
    }, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    run_server(host=args.host, port=args.port, model_path=args.model)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Defensive Phishing Email Analysis Toolkit (Header Auth, IOCs, NLP/ML & SOC Reporting).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze a single .eml file.")
    p_analyze.add_argument("file", help="Path to the .eml file.")
    p_analyze.add_argument(
        "-f", "--format",
        choices=["terminal", "json", "markdown", "html", "escalation"],
        default="terminal",
        help="Output report format (default: terminal).",
    )
    p_analyze.add_argument("-o", "--output", help="Optional path to save the rendered report.")
    p_analyze.add_argument("--model", default=None, help="Optional path to trained ML model JSON.")
    p_analyze.add_argument(
        "--enrich",
        action="store_true",
        help="Enable live DoH DNS, RDAP domain age, and VirusTotal/AbuseIPDB enrichment (uses VT_API_KEY / ABUSEIPDB_API_KEY if set).",
    )
    p_analyze.add_argument(
        "--exclude-domain",
        action="append",
        default=[],
        help="Confidential internal domain(s) to exclude from external DNS/RDAP/TI lookups (comma-separated or repeatable).",
    )
    p_analyze.set_defaults(func=_cmd_analyze)

    p_batch = sub.add_parser("batch", help="Analyze all .eml files in a directory.")
    p_batch.add_argument("directory", help="Directory containing .eml files.")
    p_batch.add_argument("-f", "--format", choices=["terminal", "json"], default="terminal")
    p_batch.add_argument("-o", "--output", help="Optional output file path.")
    p_batch.add_argument("--model", default=None, help="Optional path to trained ML model JSON.")
    p_batch.set_defaults(func=_cmd_batch)

    p_train = sub.add_parser("train", help="Train and evaluate the NLP/ML phishing classifier.")
    p_train.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH), help="Path to CSV training dataset.")
    p_train.add_argument("--output", default=str(DEFAULT_MODEL_PATH), help="Output JSON model path.")
    p_train.add_argument("--test-ratio", type=float, default=0.25, help="Holdout test fraction.")
    p_train.add_argument("--seed", type=int, default=42, help="Random seed for stratified split.")
    p_train.set_defaults(func=_cmd_train)

    p_serve = sub.add_parser("serve", help="Start the local interactive Web UI dashboard.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")
    p_serve.add_argument("--model", default=None, help="Optional path to trained ML model JSON.")
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
