"""RFC 5322 `.eml` email parser with safe attachment hashing and HTML stripping."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class _HTMLTextExtractor(HTMLParser):
    """Extracts readable text and anchor pairs from HTML email bodies."""

    def __init__(self) -> None:
        super().__init__()
        self._chunks: List[str] = []
        self._skip_depth: int = 0
        self.links: List[Tuple[str, str]] = []
        self._current_href: Optional[str] = None
        self._current_anchor_text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        lower_tag = tag.lower()
        if lower_tag in {"script", "style"}:
            self._skip_depth += 1
            return
        if lower_tag == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href:
                self._current_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        lower_tag = tag.lower()
        if lower_tag in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if lower_tag == "a" and self._current_href is not None:
            anchor = " ".join("".join(self._current_anchor_text).split())
            self.links.append((self._current_href, anchor))
            self._current_href = None
            self._current_anchor_text = []
        elif lower_tag in {"p", "br", "div", "tr", "li", "h1", "h2", "h3", "h4"}:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self._chunks.append(data)
        if self._current_href is not None:
            self._current_anchor_text.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        return re.sub(r"[ \t]+", " ", re.sub(r"\n{3,}", "\n\n", raw)).strip()


@dataclass
class EmailAttachment:
    """Metadata and cryptographic hashes for an email attachment."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    md5: str
    extension: str
    has_double_extension: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "md5": self.md5,
            "extension": self.extension,
            "has_double_extension": self.has_double_extension,
        }


@dataclass
class ParsedEmail:
    """Structured representation of a parsed email message."""

    source_name: str
    subject: str
    sender_raw: str
    sender_name: str
    sender_address: str
    to_raw: str
    date: str
    message_id: str
    reply_to_raw: str
    reply_to_address: str
    return_path_raw: str
    return_path_address: str
    x_originating_ip: str
    authentication_results: List[str] = field(default_factory=list)
    received_spf: List[str] = field(default_factory=list)
    dkim_signatures: List[str] = field(default_factory=list)
    received_headers: List[str] = field(default_factory=list)
    headers: Dict[str, List[str]] = field(default_factory=dict)
    text_body: str = ""
    html_body: str = ""
    html_text: str = ""
    html_links: List[Tuple[str, str]] = field(default_factory=list)
    attachments: List[EmailAttachment] = field(default_factory=list)

    @property
    def combined_text(self) -> str:
        """Return subject plus all readable body text for NLP and keyword checks."""
        parts = [self.subject]
        if self.text_body:
            parts.append(self.text_body)
        if self.html_text and self.html_text not in self.text_body:
            parts.append(self.html_text)
        return "\n".join(p for p in parts if p).strip()


def _detect_double_extension(filename: str) -> Tuple[str, bool]:
    """Return final extension and whether filename hides a double extension."""
    clean = filename.strip().lower()
    if "." not in clean:
        return "", False
    parts = [p for p in clean.split(".") if p]
    if len(parts) < 2:
        return "", False
    final_ext = f".{parts[-1]}"
    benign_decoy = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "csv"}
    risky_final = {
        "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta",
        "msi", "com", "pif", "lnk", "iso", "img", "dll", "jar", "zip", "rar",
    }
    has_double = len(parts) >= 3 and parts[-2] in benign_decoy and parts[-1] in risky_final
    return final_ext, has_double


def _extract_address(raw_header: str) -> Tuple[str, str]:
    name, addr = parseaddr(raw_header or "")
    return name.strip(), addr.strip().lower()


def _safe_decode_part(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
    return ""


def parse_eml_bytes(raw_bytes: bytes, source_name: str = "input.eml") -> ParsedEmail:
    """Parse raw RFC 5322 email bytes into a ParsedEmail object."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers_map: Dict[str, List[str]] = {}
    for key, value in msg.items():
        headers_map.setdefault(key, []).append(str(value))

    sender_raw = str(msg.get("From", "") or "")
    sender_name, sender_address = _extract_address(sender_raw)

    reply_to_raw = str(msg.get("Reply-To", "") or "")
    _, reply_to_address = _extract_address(reply_to_raw)

    return_path_raw = str(msg.get("Return-Path", "") or "")
    _, return_path_address = _extract_address(return_path_raw)

    text_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[EmailAttachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = str(part.get_content_type() or "application/octet-stream").lower()

            if filename or disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                fname = filename or "unnamed_attachment"
                ext, has_double = _detect_double_extension(fname)
                attachments.append(
                    EmailAttachment(
                        filename=fname,
                        content_type=content_type,
                        size_bytes=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                        md5=hashlib.md5(payload).hexdigest(),
                        extension=ext,
                        has_double_extension=has_double,
                    )
                )
            elif content_type == "text/plain":
                text_parts.append(_safe_decode_part(part))
            elif content_type == "text/html":
                html_parts.append(_safe_decode_part(part))
    else:
        content_type = str(msg.get_content_type() or "text/plain").lower()
        decoded = _safe_decode_part(msg)
        if content_type == "text/html":
            html_parts.append(decoded)
        else:
            text_parts.append(decoded)

    html_body = "\n".join(html_parts).strip()
    html_text = ""
    html_links: List[Tuple[str, str]] = []
    if html_body:
        extractor = _HTMLTextExtractor()
        extractor.feed(html_body)
        extractor.close()
        html_text = extractor.get_text()
        html_links = extractor.links

    return ParsedEmail(
        source_name=source_name,
        subject=str(msg.get("Subject", "") or "").strip(),
        sender_raw=sender_raw,
        sender_name=sender_name,
        sender_address=sender_address,
        to_raw=str(msg.get("To", "") or "").strip(),
        date=str(msg.get("Date", "") or "").strip(),
        message_id=str(msg.get("Message-ID", "") or "").strip(),
        reply_to_raw=reply_to_raw,
        reply_to_address=reply_to_address,
        return_path_raw=return_path_raw,
        return_path_address=return_path_address,
        x_originating_ip=str(msg.get("X-Originating-IP", "") or "").strip("[] "),
        authentication_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received_spf=[str(v) for v in msg.get_all("Received-SPF", [])],
        dkim_signatures=[str(v) for v in msg.get_all("DKIM-Signature", [])],
        received_headers=[str(v) for v in msg.get_all("Received", [])],
        headers=headers_map,
        text_body="\n".join(text_parts).strip(),
        html_body=html_body,
        html_text=html_text,
        html_links=html_links,
        attachments=attachments,
    )


def parse_eml_file(path: str | Path) -> ParsedEmail:
    """Read and parse an `.eml` file from disk."""
    file_path = Path(path)
    return parse_eml_bytes(file_path.read_bytes(), source_name=file_path.name)
