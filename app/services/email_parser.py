"""
Email Parser Service
Extracts key headers (From, To, Subject, Return-Path, SPF/DKIM/DMARC),
plain-text and HTML body content, hyperlinks/URLs, and attachment metadata
using Python's built-in email library.
"""

import email
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.parser import BytesParser, Parser
from email.utils import parseaddr, getaddresses
import html
import ipaddress
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


class EmailParser:
    """
    Robust email parser leveraging Python's standard email library.
    """

    # URL regex matching standard FQDNs and direct IPv4 addresses
    URL_REGEX = re.compile(
        r'https?://(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:/[^\s<>"\'\)]*)?',
        re.IGNORECASE,
    )

    # HTML <a> tag extractor (captures href and inner anchor text)
    A_TAG_REGEX = re.compile(
        r'<a\s+(?:[^>]*?\s+)?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )

    # HTML tag stripper for cleaning anchor text
    STRIP_HTML_REGEX = re.compile(r'<[^>]+>')

    # Known high-risk extensions for attachments
    DANGEROUS_EXTS = {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".hta",
        ".ps1", ".iso", ".img", ".jar", ".msi", ".pif", ".docm",
        ".xlsm", ".pptm",
    }

    @classmethod
    def parse(cls, content: Any) -> Dict[str, Any]:
        """
        Parses email from either raw bytes, string, or file-like object.
        """
        if isinstance(content, bytes):
            return cls.parse_bytes(content)
        elif isinstance(content, str):
            return cls.parse_string(content)
        elif hasattr(content, "read"):
            data = content.read()
            if isinstance(data, bytes):
                return cls.parse_bytes(data)
            return cls.parse_string(str(data))
        else:
            raise TypeError("content must be bytes, str, or readable stream")

    @classmethod
    def parse_bytes(cls, raw_bytes: bytes) -> Dict[str, Any]:
        """Parses raw email bytes using email.parser.BytesParser with default policy."""
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        except Exception:
            # Fallback to compat32 parser if strict default fails
            msg = email.message_from_bytes(raw_bytes)
        return cls._extract_email_data(msg, raw_bytes=raw_bytes)

    @classmethod
    def parse_string(cls, raw_str: str) -> Dict[str, Any]:
        """Parses raw email string using email.parser.Parser with default policy."""
        try:
            msg = Parser(policy=policy.default).parsestr(raw_str)
        except Exception:
            msg = email.message_from_string(raw_str)
        return cls._extract_email_data(msg, raw_str=raw_str)

    @classmethod
    def _decode_mime_header(cls, header_val: Any) -> str:
        """Decodes RFC 2047 MIME encoded-word headers cleanly."""
        if not header_val:
            return ""
        try:
            return str(make_header(decode_header(str(header_val))))
        except Exception:
            return str(header_val)

    @classmethod
    def _extract_email_data(
        cls,
        msg: Any,
        raw_bytes: Optional[bytes] = None,
        raw_str: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Extracts all required fields from an email message instance."""

        # 1. Key Headers
        raw_from = cls._decode_mime_header(msg.get("From", ""))
        from_name, from_address = parseaddr(raw_from)

        raw_to = cls._decode_mime_header(msg.get("To", ""))
        to_addresses = [addr for _, addr in getaddresses([raw_to]) if addr]

        raw_subject = cls._decode_mime_header(msg.get("Subject", ""))
        return_path = cls._decode_mime_header(msg.get("Return-Path", "")).strip("<> ")
        reply_to = cls._decode_mime_header(msg.get("Reply-To", ""))
        date = cls._decode_mime_header(msg.get("Date", ""))
        message_id = cls._decode_mime_header(msg.get("Message-ID", ""))

        # 2. Authentication Indicators (SPF, DKIM, DMARC)
        auth_indicators = cls._extract_authentication_results(msg)

        # 3. Plain-text and HTML body contents & Attachments
        plain_text_parts: List[str] = []
        html_parts: List[str] = []
        attachments: List[Dict[str, Any]] = []

        if msg.is_multipart():
            for part in msg.walk():
                cls._process_mime_part(part, plain_text_parts, html_parts, attachments)
        else:
            cls._process_mime_part(msg, plain_text_parts, html_parts, attachments)

        plain_text_body = "\n\n".join(part.strip() for part in plain_text_parts if part.strip())
        html_body = "\n\n".join(part.strip() for part in html_parts if part.strip())

        # If body is empty and not multipart, attempt fallback raw payload decode
        if not plain_text_body and not html_body:
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or "utf-8"
                    plain_text_body = payload.decode(charset, errors="replace")
                else:
                    raw_p = msg.get_payload()
                    if isinstance(raw_p, str):
                        plain_text_body = raw_p
            except Exception:
                pass

        # 4. Extract Hyperlinks / URLs from Body
        urls = cls._extract_urls(plain_text_body, html_body)

        headers_data = {
            "from": {
                "raw": raw_from,
                "name": from_name,
                "address": from_address,
            },
            "to": {
                "raw": raw_to,
                "addresses": to_addresses,
            },
            "subject": raw_subject,
            "return_path": return_path,
            "reply_to": reply_to,
            "date": date,
            "message_id": message_id,
            "authentication": auth_indicators,
        }

        return {
            "headers": headers_data,
            "body": {
                "plain_text": plain_text_body,
                "html": html_body,
                "has_plain_text": bool(plain_text_body.strip()),
                "has_html": bool(html_body.strip()),
            },
            "urls": urls,
            "attachments": attachments,
            "total_urls": len(urls),
            "total_attachments": len(attachments),
        }

    @classmethod
    def _process_mime_part(
        cls,
        part: Any,
        plain_text_parts: List[str],
        html_parts: List[str],
        attachments: List[Dict[str, Any]],
    ) -> None:
        """Processes an individual MIME part to classify body text vs attachment."""
        content_disposition = str(part.get("Content-Disposition", "") or "")
        content_type = part.get_content_type()
        filename = part.get_filename()

        # Filename decoding
        if filename:
            filename = cls._decode_mime_header(filename)

        is_attachment = (
            "attachment" in content_disposition.lower()
            or bool(filename)
            or (content_type not in ["text/plain", "text/html", "multipart/alternative", "multipart/mixed", "multipart/related"] and content_disposition)
        )

        if is_attachment:
            # Attachment handling
            ext = os.path.splitext(filename)[1].lower() if filename else ""
            payload_data = None
            size_bytes = 0
            try:
                payload_data = part.get_payload(decode=True)
                if payload_data:
                    size_bytes = len(payload_data)
            except Exception:
                pass

            attachments.append({
                "filename": filename or "untitled_attachment",
                "extension": ext,
                "content_type": content_type,
                "size_bytes": size_bytes,
                "is_dangerous_extension": ext in cls.DANGEROUS_EXTS,
                "content_disposition": content_disposition,
                "raw_bytes": payload_data,
            })
            return

        # Body parts handling
        if content_type == "text/plain":
            try:
                text = part.get_content()
                if isinstance(text, str):
                    plain_text_parts.append(text)
                else:
                    payload = part.get_payload(decode=True)
                    charset = part.get_content_charset() or "utf-8"
                    plain_text_parts.append(payload.decode(charset, errors="replace"))
            except Exception:
                payload = part.get_payload(decode=True)
                if payload:
                    plain_text_parts.append(payload.decode("utf-8", errors="replace"))
                else:
                    plain_text_parts.append(str(part.get_payload() or ""))

        elif content_type == "text/html":
            try:
                text = part.get_content()
                if isinstance(text, str):
                    html_parts.append(text)
                else:
                    payload = part.get_payload(decode=True)
                    charset = part.get_content_charset() or "utf-8"
                    html_parts.append(payload.decode(charset, errors="replace"))
            except Exception:
                payload = part.get_payload(decode=True)
                if payload:
                    html_parts.append(payload.decode("utf-8", errors="replace"))
                else:
                    html_parts.append(str(part.get_payload() or ""))

    @classmethod
    def _extract_authentication_results(cls, msg: Any) -> Dict[str, Any]:
        """
        Parses SPF, DKIM, and DMARC authentication verdicts from headers such as:
        - Authentication-Results
        - ARC-Authentication-Results
        - Received-SPF
        - DKIM-Signature
        """
        auth_results_raw = msg.get_all("Authentication-Results", [])
        arc_auth_results_raw = msg.get_all("ARC-Authentication-Results", [])
        received_spf_raw = msg.get_all("Received-SPF", [])
        dkim_sigs = msg.get_all("DKIM-Signature", [])

        all_auth_text = " ; ".join(
            [str(x) for x in (auth_results_raw + arc_auth_results_raw + received_spf_raw)]
        )

        spf_result = cls._parse_spf(all_auth_text, received_spf_raw)
        dkim_result = cls._parse_dkim(all_auth_text, dkim_sigs)
        dmarc_result = cls._parse_dmarc(all_auth_text)

        return {
            "spf": spf_result,
            "dkim": dkim_result,
            "dmarc": dmarc_result,
            "has_dkim_signature": len(dkim_sigs) > 0,
            "raw_authentication_results": [str(x) for x in auth_results_raw],
            "raw_received_spf": [str(x) for x in received_spf_raw],
        }

    @classmethod
    def _parse_spf(cls, all_auth: str, received_spf: List[Any]) -> Dict[str, Any]:
        """Extracts SPF verdict and details."""
        status = "none"
        details = ""

        # Check Authentication-Results for spf=<result>
        m = re.search(r'\bspf=(\w+)(?:\s+\(([^)]*)\))?', all_auth, re.IGNORECASE)
        if m:
            status = m.group(1).lower()
            details = m.group(2) or ""
        elif received_spf:
            # Check Received-SPF: pass (client-ip=...)
            spf_first = str(received_spf[0])
            m2 = re.match(r'^\s*(\w+)', spf_first)
            if m2:
                status = m2.group(1).lower()
                details = spf_first.strip()

        return {
            "status": status,
            "is_pass": status == "pass",
            "details": details.strip(),
        }

    @classmethod
    def _parse_dkim(cls, all_auth: str, dkim_sigs: List[Any]) -> Dict[str, Any]:
        """Extracts DKIM verdict, signing domain, and details."""
        status = "none"
        domain = ""
        details = ""

        m = re.search(r'\bdkim=(\w+)(?:\s+\(([^)]*)\))?(?:\s+header\.[is]=([^\s;]+))?', all_auth, re.IGNORECASE)
        if m:
            status = m.group(1).lower()
            details = m.group(2) or ""
            if m.group(3):
                domain = m.group(3)

        if not domain and dkim_sigs:
            # Extract d= from DKIM-Signature header
            sig_str = str(dkim_sigs[0])
            m_d = re.search(r'\bd=([a-zA-Z0-9.-]+)', sig_str)
            if m_d:
                domain = m_d.group(1)

        return {
            "status": status,
            "is_pass": status == "pass",
            "domain": domain,
            "details": details.strip(),
        }

    @classmethod
    def _parse_dmarc(cls, all_auth: str) -> Dict[str, Any]:
        """Extracts DMARC verdict, policy action, and details."""
        status = "none"
        policy = "none"
        details = ""

        m = re.search(r'\bdmarc=(\w+)(?:\s+\(([^)]*)\))?', all_auth, re.IGNORECASE)
        if m:
            status = m.group(1).lower()
            details = (m.group(2) or "").strip()

            # Find policy (e.g. p=reject or action=reject) inside details or surrounding clause
            m_pol = re.search(r'\b(?:action|p)=(\w+)', details or all_auth, re.IGNORECASE)
            if m_pol:
                policy = m_pol.group(1).lower()

        return {
            "status": status,
            "is_pass": status == "pass",
            "policy": policy,
            "details": details.strip(),
        }

    @classmethod
    def _extract_urls(cls, plain_text: str, html_content: str) -> List[Dict[str, Any]]:
        """
        Extracts hyperlinks from HTML (<a> tags) and plain-text.
        Captures anchor text to identify phishing link spoofing.
        """
        seen_urls = set()
        results: List[Dict[str, Any]] = []

        # 1. Extract from HTML <a> tags (captures href & visible label)
        if html_content:
            matches = cls.A_TAG_REGEX.findall(html_content)
            for href, anchor_inner in matches:
                clean_href = href.strip()
                if not clean_href or clean_href.lower().startswith(("mailto:", "javascript:", "tel:", "#")):
                    continue

                clean_text = cls.STRIP_HTML_REGEX.sub("", anchor_inner).strip()
                clean_text = html.unescape(clean_text)

                parsed = urlparse(clean_href)
                domain = parsed.hostname or ""

                # Check if visible text masquerades as another domain (anchor text spoofing)
                is_deceptive = False
                text_url_match = cls.URL_REGEX.search(clean_text)
                if text_url_match:
                    try:
                        text_domain = urlparse(text_url_match.group(0)).hostname or ""
                        if text_domain and domain and text_domain.lower() != domain.lower():
                            is_deceptive = True
                    except Exception:
                        pass

                is_ip = False
                if domain:
                    try:
                        ipaddress.ip_address(domain)
                        is_ip = True
                    except ValueError:
                        pass

                if clean_href not in seen_urls:
                    seen_urls.add(clean_href)
                    results.append({
                        "url": clean_href,
                        "domain": domain,
                        "anchor_text": clean_text,
                        "source": "html_anchor",
                        "is_ip_address": is_ip,
                        "is_deceptive_anchor": is_deceptive,
                    })

        # 2. Extract from plain-text body
        if plain_text:
            text_matches = cls.URL_REGEX.findall(plain_text)
            for url in text_matches:
                clean_url = url.rstrip(".,;)>'\"")
                if clean_url in seen_urls:
                    continue

                parsed = urlparse(clean_url)
                domain = parsed.hostname or ""

                is_ip = False
                if domain:
                    try:
                        ipaddress.ip_address(domain)
                        is_ip = True
                    except ValueError:
                        pass

                seen_urls.add(clean_url)
                results.append({
                    "url": clean_url,
                    "domain": domain,
                    "anchor_text": "",
                    "source": "plain_text",
                    "is_ip_address": is_ip,
                    "is_deceptive_anchor": False,
                })

        return results


def parse_email(content: Any) -> Dict[str, Any]:
    """Helper functional interface to EmailParser.parse."""
    return EmailParser.parse(content)
