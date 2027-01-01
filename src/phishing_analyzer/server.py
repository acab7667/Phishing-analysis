"""Zero-dependency local HTTP server for the Phishing Analysis Web Dashboard."""

from __future__ import annotations

import json
import mimetypes
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .analyzer import PACKAGE_ROOT, PhishingAnalyzer
from .reporter import format_markdown

WEB_DIR = PACKAGE_ROOT / "web"
SAMPLES_DIR = PACKAGE_ROOT / "samples"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB safety limit


def create_handler(analyzer: PhishingAnalyzer):
    """Build an HTTP request handler class bound to an analyzer instance."""

    class PhishingWebHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Keep server logs clean and concise
            print(f"[web] {self.address_string()} - {format % args}")

        def _send_json(self, payload: object, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str) -> None:
            clean_rel = "index.html" if rel_path in {"", "/"} else rel_path.lstrip("/")
            candidate = (WEB_DIR / clean_rel).resolve()
            web_root = WEB_DIR.resolve()
            if not str(candidate).startswith(str(web_root)) or not candidate.is_file():
                self.send_error(HTTPStatus.NOT_FOUND, "Static asset not found")
                return

            content_type, _ = mimetypes.guess_type(str(candidate))
            data = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json({
                    "status": "ok",
                    "engine": "python-backend",
                    "enrichment": {
                        "doh": True,
                        "rdap": True,
                        "virustotal": bool(os.environ.get("VT_API_KEY")),
                        "abuseipdb": bool(os.environ.get("ABUSEIPDB_API_KEY")),
                    },
                })
                return

            if path == "/api/model-info":
                self._send_json({
                    "model_type": "TF-IDF + Multinomial Naive Bayes",
                    "trained_samples": analyzer.model.trained_samples,
                    "class_counts": analyzer.model.class_counts,
                    "vocabulary_size": len(analyzer.model.idf),
                })
                return

            if path == "/api/samples":
                items = []
                if SAMPLES_DIR.is_dir():
                    for eml in sorted(SAMPLES_DIR.glob("*.eml")):
                        items.append({"filename": eml.name, "size_bytes": eml.stat().st_size})
                self._send_json({"samples": items})
                return

            if path.startswith("/api/samples/"):
                filename = Path(path.removeprefix("/api/samples/")).name
                target = (SAMPLES_DIR / filename).resolve()
                if not str(target).startswith(str(SAMPLES_DIR.resolve())) or not target.is_file():
                    self._send_json({"error": "Sample not found"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({
                    "filename": filename,
                    "raw_email": target.read_text(encoding="utf-8", errors="replace"),
                })
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/analyze":
                self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
                return

            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_UPLOAD_BYTES:
                self._send_json(
                    {"error": "Payload must be between 1 byte and 5 MB."},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return

            raw_body = self.rfile.read(length)
            content_type = (self.headers.get("Content-Type") or "").lower()

            enrich = False
            excluded_domains = []
            if "application/json" in content_type:
                try:
                    data = json.loads(raw_body.decode("utf-8"))
                except json.JSONDecodeError:
                    self._send_json({"error": "Invalid JSON body."}, status=HTTPStatus.BAD_REQUEST)
                    return
                raw_email = str(data.get("raw_email", ""))
                filename = str(data.get("filename", "pasted_email.eml")) or "pasted_email.eml"
                enrich = bool(data.get("enrich", False))
                raw_ex = data.get("excluded_domains") or []
                if isinstance(raw_ex, list):
                    excluded_domains = [str(x).strip() for x in raw_ex if str(x).strip()]
                email_bytes = raw_email.encode("utf-8")
            else:
                email_bytes = raw_body
                filename = "uploaded.eml"

            if not email_bytes.strip():
                self._send_json({"error": "Email content is empty."}, status=HTTPStatus.BAD_REQUEST)
                return

            report = analyzer.analyze_bytes(
                email_bytes,
                source_name=filename,
                enrich=enrich,
                excluded_domains=excluded_domains,
            )
            payload = report.to_dict()
            payload["markdown_report"] = format_markdown(report)
            self._send_json(payload)

    return PhishingWebHandler


def run_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    model_path: Optional[str | Path] = None,
) -> None:
    """Start the local web dashboard server."""
    analyzer = PhishingAnalyzer(model_path=model_path)
    handler = create_handler(analyzer)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Phishing Analysis Dashboard running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()
