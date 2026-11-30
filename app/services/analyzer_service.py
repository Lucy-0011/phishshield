import re
from typing import List, Dict, Any, Tuple
from urllib.parse import urlparse
import ipaddress
from email.utils import parseaddr

from ..models.email_models import (
    EmailAnalysisResponse,
    Indicator,
    SeverityLevel,
    RiskCategory,
    UrlAnalysisItem,
)

class EmailAnalyzerService:
    """
    Core heuristic & behavioral analysis engine for phishing detection.
    Analyzes sender integrity, lexical urgency triggers, URL reputations,
    attachment threat levels, and header anomalies.
    """

    # Suspicious urgency keywords
    URGENCY_KEYWORDS = [
        "urgent", "immediately", "immediate action", "within 24 hours", "within 12 hours",
        "account suspended", "account locked", "unauthorized access", "unauthorized activity",
        "security alert", "suspicious activity", "final notice", "verify your identity",
        "action required", "terminate your account", "deactivated", "restriction",
    ]

    # Credential & financial harvesting keywords
    CREDENTIAL_KEYWORDS = [
        "password reset", "reset your password", "confirm your credentials",
        "login here", "click here to verify", "update billing", "payment failed",
        "wire transfer", "bitcoin", "crypto", "gift card", "social security",
        "ssn", "credit card", "bank account", "inherited funds", "claim your reward",
    ]

    # Generic greetings often seen in bulk phishing
    GENERIC_GREETINGS = [
        "dear customer", "dear user", "valued customer", "dear account holder",
        "dear client", "undisclosed-recipients", "dear member",
    ]

    # Common brand names impersonated by phishers
    TARGETED_BRANDS = [
        "paypal", "microsoft", "google", "apple", "amazon", "netflix",
        "chase", "wells fargo", "bank of america", "facebook", "instagram",
        "linkedin", "coinbase", "binance", "dhl", "fedex", "usps", "dropbox",
    ]

    # Common URL shorteners
    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "ow.ly", "cutt.ly",
        "tiny.cc", "goo.gl", "shorte.st",
    }

    # High-abuse TLDs frequently used in phishing campaigns
    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".club", ".icu", ".buzz", ".click", ".tk", ".ml",
        ".ga", ".cf", ".gq", ".live", ".rest", ".fit", ".work", ".bar",
    }

    # Dangerous attachment extensions
    DANGEROUS_EXTENSIONS = {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".hta", ".ps1",
        ".iso", ".img", ".jar", ".msi", ".pif",
    }
    MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
    ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso"}

    def __init__(self):
        # Regex to locate URLs in text or html (including raw IP address hosts)
        self.url_regex = re.compile(
            r'https?://(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:/[^\s<>"\'\)]*)?',
            re.IGNORECASE,
        )

    def analyze(
        self,
        sender: str,
        subject: str,
        body: str,
        reply_to: str = "",
        attachments: List[str] = None,
    ) -> EmailAnalysisResponse:
        attachments = attachments or []
        indicators: List[Indicator] = []
        raw_score = 0
        recommendations: List[str] = []

        # 1. Analyze Sender Header
        sender_analysis, sender_score = self._analyze_sender(sender, reply_to, indicators)
        raw_score += sender_score

        # 2. Analyze Subject Line
        subject_analysis, subject_score = self._analyze_subject(subject, indicators)
        raw_score += subject_score

        # 3. Analyze Body Text & Urgency/Credential cues
        body_score = self._analyze_body_content(body, indicators)
        raw_score += body_score

        # 4. Analyze Extracted URLs
        urls_found, url_score = self._analyze_urls(body, indicators)
        raw_score += url_score

        # 5. Analyze Attachments
        att_results, att_score = self._analyze_attachments(attachments, indicators)
        raw_score += att_score

        # Final Score Normalization (0 to 100)
        risk_score = min(max(raw_score, 0), 100)

        # Risk Category classification
        if risk_score >= 60:
            category = RiskCategory.HIGH_RISK
            summary = (
                "CRITICAL WARNING: This email displays multiple strong indicators of a malicious phishing attempt "
                "or credential harvesting campaign. Do not click links, open attachments, or reply."
            )
            recommendations.append("Do not click any embedded links or download attachments.")
            recommendations.append("Do not reply with sensitive details or credentials.")
            recommendations.append("Report this message directly to your organization's IT/SOC team.")
            recommendations.append("Verify the sender's identity through an independent, trusted channel.")
        elif risk_score >= 25:
            category = RiskCategory.SUSPICIOUS
            summary = (
                "CAUTION: This email exhibits suspicious characteristics such as urgency cues, "
                "external/shortened links, or potential domain inconsistencies. Exercise elevated caution."
            )
            recommendations.append("Inspect sender domain and links carefully before proceeding.")
            recommendations.append("Avoid providing passwords, OTPs, or financial transactions.")
            recommendations.append("Verify unexpected requests by calling the known official phone number.")
        else:
            category = RiskCategory.SAFE
            summary = (
                "LOW RISK: No blatant phishing markers or high-severity indicators were identified. "
                "Always remain vigilant when handling unsolicited requests."
            )
            recommendations.append("Standard security practices apply; maintain normal vigilance.")

        return EmailAnalysisResponse(
            risk_score=risk_score,
            risk_category=category,
            summary=summary,
            sender_analysis=sender_analysis,
            subject_analysis=subject_analysis,
            urls_found=urls_found,
            attachments_found=att_results,
            indicators=indicators,
            recommendations=recommendations,
        )

    def _analyze_sender(
        self, sender: str, reply_to: str, indicators: List[Indicator]
    ) -> Tuple[Dict[str, Any], int]:
        score = 0
        analysis: Dict[str, Any] = {"raw": sender}

        if not sender or not sender.strip():
            return analysis, 0

        display_name, email_address = parseaddr(sender)
        analysis["display_name"] = display_name
        analysis["email_address"] = email_address

        domain = email_address.split("@")[-1].lower() if "@" in email_address else ""
        analysis["domain"] = domain

        # Check friendly name impersonation
        if display_name:
            display_lower = display_name.lower()
            for brand in self.TARGETED_BRANDS:
                if brand in display_lower and brand not in domain:
                    score += 35
                    indicators.append(
                        Indicator(
                            category="Sender Impersonation",
                            severity=SeverityLevel.HIGH,
                            title=f"Potential Brand Spoofing ({brand.title()})",
                            detail=(
                                f"The display name claims to be '{display_name}', but the sending domain "
                                f"is '{domain}', which does not belong to {brand.title()}."
                            ),
                        )
                    )
                    break

        # Check free webmail acting as official corporate communication
        free_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "protonmail.com"}
        if domain in free_domains and display_name:
            display_lower = display_name.lower()
            if any(term in display_lower for term in ["security", "support", "billing", "service", "admin", "it dept"]):
                score += 25
                indicators.append(
                    Indicator(
                        category="Sender Integrity",
                        severity=SeverityLevel.MEDIUM,
                        title="Free Webmail Provider Used for Corporate/Security Notification",
                        detail=f"The sender claims administrative authority ('{display_name}') but sends from a public provider ({domain}).",
                    )
                )

        # Reply-To mismatch
        if reply_to and reply_to.strip():
            _, reply_addr = parseaddr(reply_to)
            reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
            analysis["reply_to_address"] = reply_addr
            analysis["reply_to_domain"] = reply_domain

            is_same_domain = (domain == reply_domain) or reply_domain.endswith("." + domain) or domain.endswith("." + reply_domain)
            if domain and reply_domain and not is_same_domain:
                score += 25
                indicators.append(
                    Indicator(
                        category="Header Inconsistency",
                        severity=SeverityLevel.HIGH,
                        title="From and Reply-To Domain Mismatch",
                        detail=f"Replies will be directed to '{reply_domain}' instead of the sender's domain '{domain}'.",
                    )
                )

        return analysis, score

    def _analyze_subject(
        self, subject: str, indicators: List[Indicator]
    ) -> Tuple[Dict[str, Any], int]:
        score = 0
        analysis: Dict[str, Any] = {"raw": subject}

        if not subject:
            return analysis, 0

        subject_lower = subject.lower()

        # Excessive urgency in subject
        matched_urgency = [k for k in self.URGENCY_KEYWORDS if k in subject_lower]
        if matched_urgency:
            score += 15
            indicators.append(
                Indicator(
                    category="Urgency & Pressure",
                    severity=SeverityLevel.MEDIUM,
                    title="Urgent Subject Line Trigger",
                    detail=f"Subject contains panic or urgency triggers: '{', '.join(matched_urgency)}'.",
                )
            )

        # Look for Fwd: or Re: deception
        if re.match(r"^(re:|fwd:)\s*", subject_lower) and "ticket" not in subject_lower:
            analysis["has_fake_thread_prefix"] = True

        # All CAPS subject
        letters = [c for c in subject if c.isalpha()]
        if len(letters) > 10 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.75:
            score += 10
            indicators.append(
                Indicator(
                    category="Psychological Manipulation",
                    severity=SeverityLevel.LOW,
                    title="Excessive Capitalization in Subject",
                    detail="Aggressive uppercase text used to induce panic or grab unwarranted attention.",
                )
            )

        return analysis, score

    def _analyze_body_content(self, body: str, indicators: List[Indicator]) -> int:
        score = 0
        body_lower = body.lower()

        # 1. Urgency Keywords
        urgency_hits = [k for k in self.URGENCY_KEYWORDS if k in body_lower]
        if len(urgency_hits) >= 2:
            score += 20
            indicators.append(
                Indicator(
                    category="Urgency & Coercion",
                    severity=SeverityLevel.HIGH,
                    title="Multiple Urgency / Threat Keywords Detected",
                    detail=f"Identified fear-inducing phrases: {', '.join(urgency_hits[:4])}.",
                )
            )
        elif len(urgency_hits) == 1:
            score += 10
            indicators.append(
                Indicator(
                    category="Urgency & Coercion",
                    severity=SeverityLevel.MEDIUM,
                    title="Urgency Keywords Detected",
                    detail=f"Found: '{urgency_hits[0]}'.",
                )
            )

        # 2. Credential & Financial Triggers
        cred_hits = [k for k in self.CREDENTIAL_KEYWORDS if k in body_lower]
        if cred_hits:
            score += 25
            indicators.append(
                Indicator(
                    category="Credential / Asset Harvesting",
                    severity=SeverityLevel.HIGH,
                    title="Call to Disclose Sensitive Information or Funds",
                    detail=f"Identified credential/financial trigger phrases: {', '.join(cred_hits[:3])}.",
                )
            )

        # 3. Generic Greeting
        greeting_hits = [g for g in self.GENERIC_GREETINGS if g in body_lower]
        if greeting_hits:
            score += 10
            indicators.append(
                Indicator(
                    category="Impersonal Phishing Lure",
                    severity=SeverityLevel.LOW,
                    title="Generic Greeting Pattern",
                    detail=f"Email uses an impersonal greeting ('{greeting_hits[0]}') typical of mass phishing.",
                )
            )

        return score

    def _analyze_urls(
        self, body: str, indicators: List[Indicator]
    ) -> Tuple[List[UrlAnalysisItem], int]:
        score = 0
        urls_found: List[UrlAnalysisItem] = []
        raw_urls = list(set(self.url_regex.findall(body)))

        for raw_url in raw_urls[:15]:  # Limit inspection to top 15 URLs
            try:
                parsed = urlparse(raw_url)
                domain = parsed.hostname or ""
            except Exception:
                continue

            item = UrlAnalysisItem(url=raw_url, domain=domain)

            # Check if domain is a raw IP address
            try:
                ipaddress.ip_address(domain)
                item.is_ip = True
                item.risk_notes.append("Direct IP address used instead of reputable domain name")
                score += 35
                indicators.append(
                    Indicator(
                        category="Suspicious Link",
                        severity=SeverityLevel.CRITICAL,
                        title="Raw IP Address URL Found",
                        detail=f"URL links directly to numeric IP address '{domain}' ({raw_url}).",
                    )
                )
            except ValueError:
                pass

            # Check for URL shorteners
            if domain.lower() in self.URL_SHORTENERS:
                item.is_shortener = True
                item.risk_notes.append("Shortened URL masks final destination")
                score += 20
                indicators.append(
                    Indicator(
                        category="Obfuscated Link",
                        severity=SeverityLevel.MEDIUM,
                        title="URL Shortener Detected",
                        detail=f"Destination obscured using shortening service '{domain}'.",
                    )
                )

            # Check for high-risk TLD
            for tld in self.SUSPICIOUS_TLDS:
                if domain.lower().endswith(tld):
                    item.is_suspicious_tld = True
                    item.risk_notes.append(f"High-abuse top-level domain ({tld})")
                    score += 15
                    indicators.append(
                        Indicator(
                            category="Suspicious Domain",
                            severity=SeverityLevel.MEDIUM,
                            title="Abnormal Top-Level Domain",
                            detail=f"Domain '{domain}' uses high-risk TLD '{tld}'.",
                        )
                    )
                    break

            urls_found.append(item)

        return urls_found, score

    def _analyze_attachments(
        self, attachments: List[str], indicators: List[Indicator]
    ) -> Tuple[List[Dict[str, Any]], int]:
        score = 0
        results: List[Dict[str, Any]] = []

        for att in attachments:
            clean_att = att.strip()
            if not clean_att:
                continue

            att_lower = clean_att.lower()
            risk_type = "safe"
            note = "Standard attachment format"

            # Check double extensions (e.g. invoice.pdf.exe)
            parts = clean_att.split(".")
            if len(parts) > 2:
                sec_ext = "." + parts[-2].lower()
                final_ext = "." + parts[-1].lower()
                if final_ext in self.DANGEROUS_EXTENSIONS or (sec_ext in [".pdf", ".doc", ".jpg"] and final_ext in self.DANGEROUS_EXTENSIONS | self.ARCHIVE_EXTENSIONS):
                    score += 40
                    risk_type = "critical"
                    note = "Deceptive double file extension detected (e.g., masquerading as a document)"
                    indicators.append(
                        Indicator(
                            category="Malicious Attachment",
                            severity=SeverityLevel.CRITICAL,
                            title="Deceptive Double Extension Attachment",
                            detail=f"Attachment '{clean_att}' appears to conceal an executable or script.",
                        )
                    )

            # Check dangerous standalone extension
            if any(att_lower.endswith(ext) for ext in self.DANGEROUS_EXTENSIONS):
                score += 35
                risk_type = "high"
                note = "Directly executable or script payload"
                indicators.append(
                    Indicator(
                        category="Malicious Attachment",
                        severity=SeverityLevel.HIGH,
                        title="Dangerous Executable/Script Attachment",
                        detail=f"Attachment '{clean_att}' contains an executable file extension.",
                    )
                )
            elif any(att_lower.endswith(ext) for ext in self.MACRO_EXTENSIONS):
                score += 25
                risk_type = "medium"
                note = "Macro-enabled office document (potential VBA payload)"
                indicators.append(
                    Indicator(
                        category="Malicious Attachment",
                        severity=SeverityLevel.HIGH,
                        title="Macro-Enabled Document Attachment",
                        detail=f"Attachment '{clean_att}' may contain embedded macros.",
                    )
                )

            results.append({
                "filename": clean_att,
                "risk_type": risk_type,
                "note": note,
            })

        return results, score
