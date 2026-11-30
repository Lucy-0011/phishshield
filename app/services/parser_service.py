import email
from email import policy
from email.parser import BytesParser, Parser
from typing import Dict, Any, List, Tuple
import re

class EmailParserService:
    """
    Parses raw RFC 822 / MIME emails and extracts structured metadata, headers,
    attachments, and body content (plain text & HTML).
    """

    @staticmethod
    def parse_raw_email(raw_text: str) -> Dict[str, Any]:
        """Parses a string representing raw email content."""
        try:
            msg = Parser(policy=policy.default).parsestr(raw_text)
        except Exception:
            # Fallback parser if default fails
            msg = email.message_from_string(raw_text)

        subject = str(msg.get("subject", "") or "")
        sender = str(msg.get("from", "") or "")
        reply_to = str(msg.get("reply-to", "") or "")
        to = str(msg.get("to", "") or "")
        date = str(msg.get("date", "") or "")
        auth_results = str(msg.get("authentication-results", "") or "")

        body_parts: List[str] = []
        attachments: List[str] = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                content_type = part.get_content_type()
                filename = part.get_filename()

                if filename:
                    attachments.append(filename)
                elif "attachment" in content_disposition:
                    if filename:
                        attachments.append(filename)
                elif content_type in ["text/plain", "text/html"]:
                    try:
                        payload = part.get_payload(decode=True)
                        charset = part.get_content_charset() or "utf-8"
                        body_parts.append(payload.decode(charset, errors="replace"))
                    except Exception:
                        pass
        else:
            try:
                payload = msg.get_payload(decode=True)
                charset = msg.get_content_charset() or "utf-8"
                if payload:
                    body_parts.append(payload.decode(charset, errors="replace"))
                else:
                    body_parts.append(str(msg.get_payload() or ""))
            except Exception:
                body_parts.append(str(msg.get_payload() or ""))

        full_body = "\n".join(body_parts).strip()
        if not full_body:
            # If standard parser didn't find parts, raw_text might just be plaintext
            full_body = raw_text

        return {
            "subject": subject,
            "sender": sender,
            "reply_to": reply_to,
            "to": to,
            "date": date,
            "auth_results": auth_results,
            "body": full_body,
            "attachments": attachments,
        }

    @staticmethod
    def parse_bytes_email(raw_bytes: bytes) -> Dict[str, Any]:
        """Parses byte content (.eml upload)."""
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
            # Re-use string parsing logic with decoded or converted headers
            raw_str = raw_bytes.decode("utf-8", errors="replace")
            return EmailParserService.parse_raw_email(raw_str)
        except Exception as e:
            return {
                "subject": "",
                "sender": "",
                "reply_to": "",
                "to": "",
                "date": "",
                "auth_results": "",
                "body": raw_bytes.decode("utf-8", errors="replace"),
                "attachments": [],
                "error": str(e),
            }
