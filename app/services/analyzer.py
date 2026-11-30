"""
Explainability & Threat Analysis Service (services/analyzer.py)
Combines Machine Learning prediction (XGBoost), SHAP feature attribution explainability,
and multi-vector email heuristic checks (SPF/DKIM/DMARC, URL mismatches, attachments,
sender spoofing) into a comprehensive structured Red Flags report.
"""

import ipaddress
import logging
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import joblib
import numpy as np
import requests

# Import our email parser
from .email_parser import EmailParser

logger = logging.getLogger("ExplainableAnalyzer")


class EmailAnalysisService:
    """
    Unified analyzer combining XGBoost ML inference, SHAP TreeExplainer,
    and rule-based heuristics.
    """

    # URL regex matching standard FQDNs and direct IPv4 addresses
    URL_REGEX = re.compile(
        r'https?://(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::\d+)?(?:/[^\s<>"\'\)]*)?',
        re.IGNORECASE,
    )

    # Known URL shortener services
    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "ow.ly", "cutt.ly",
        "tiny.cc", "goo.gl", "shorte.st", "bl.ink", "rebrand.ly", "shorturl.at",
        "buff.ly", "adf.ly", "bit.do", "mcaf.ee", "su.pr", "s.id", "v.gd",
        "clck.ru", "rotf.lol", "trib.al",
    }

    # Known IP loggers, telemetry trackers & grabber domains
    IP_LOGGER_DOMAINS = {
        "grabify.link", "iplogger.org", "iplogger.com", "iplogger.ru", "iplogger.info",
        "2no.co", "yipl.me", "yip.su", "iplis.ru", "ezstat.ru", "whatstheirip.com",
        "blasze.com", "ps3cfw.com", "spys.one", "bmwforum.co", "leancoding.co",
        "spottyfly.com", "stopify.co", "yooutube.com", "star-fall.top",
        "gamingfun.me", "dateing.club", "headshot.monster", "monicso.ru",
        "curiouscat.live", "catsnthings.fun", "locationtracker.me", "ip-tracker.org",
        "trackip.net",
    }

    # High-abuse TLDs frequently used in phishing campaigns
    SUSPICIOUS_TLDS = {
        ".xyz", ".top", ".club", ".icu", ".buzz", ".click", ".tk", ".ml",
        ".ga", ".cf", ".gq", ".live", ".rest", ".fit", ".work", ".bar",
        ".support", ".security",
    }

    # Common brand targets for spoofing checks
    TARGETED_BRANDS = [
        "paypal", "microsoft", "google", "apple", "amazon", "netflix",
        "chase", "wells fargo", "bank of america", "facebook", "instagram",
        "linkedin", "coinbase", "binance", "dhl", "fedex", "usps", "dropbox",
    ]

    _model = None
    _vectorizer = None
    _explainer = None
    _loaded = False

    @classmethod
    def load_artifacts(cls, models_dir: Optional[Path] = None) -> bool:
        """
        Loads the trained model, vectorizer, and SHAP explainer into memory.
        """
        if cls._loaded and cls._model is not None:
            return True

        if models_dir is None:
            # Check standard project locations
            base_dir = Path(__file__).resolve().parent.parent.parent
            candidates = [
                base_dir / "models",
                Path("models").resolve(),
                Path(__file__).resolve().parent.parent / "models",
            ]
            for candidate in candidates:
                if (candidate / "model.joblib").exists():
                    models_dir = candidate
                    break

        if not models_dir or not (models_dir / "model.joblib").exists():
            logger.warning(f"Model artifacts not found in {models_dir}. ML inference will be bypassed.")
            return False

        try:
            cls._model = joblib.load(models_dir / "model.joblib")
            cls._vectorizer = joblib.load(models_dir / "vectorizer.joblib")
            cls._explainer = joblib.load(models_dir / "explainer.joblib")
            cls._loaded = True
            logger.info(f"Loaded ML model, vectorizer, and SHAP explainer from {models_dir}")
            return True
        except Exception as e:
            logger.error(f"Failed to load ML artifacts: {e}")
            return False

    @classmethod
    def extract_urls(cls, text: str) -> List[str]:
        """
        Extracts all HTTP/HTTPS links from raw or parsed email text.
        """
        if not text:
            return []
        matches = cls.URL_REGEX.findall(text)
        cleaned: List[str] = []
        seen = set()
        for m in matches:
            c = m.rstrip(".,;)>'\"")
            if c and c not in seen:
                seen.add(c)
                cleaned.append(c)
        return cleaned

    @classmethod
    def resolve_url_redirect(cls, url: str, timeout: float = 3.5) -> Dict[str, Any]:
        """
        Safely resolves HTTP/HTTPS redirects using Python's requests library.
        Enforces allow_redirects=True, safe User-Agent header, and strict timeout.
        Returns final destination URL, status code, redirect history, and destination domain.
        """
        safe_headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/122.0.0.0 Safari/537.36 PhishGuard-URLResolver/1.0"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        parsed_orig = urlparse(url)
        orig_domain = (parsed_orig.hostname or "").lower()

        try:
            # Use stream=True to inspect headers and redirects without downloading large response payloads
            resp = requests.get(
                url,
                allow_redirects=True,
                headers=safe_headers,
                timeout=timeout,
                stream=True,
            )
            final_url = resp.url
            status_code = resp.status_code
            history_urls = [r.url for r in resp.history]
            parsed_final = urlparse(final_url)
            final_domain = (parsed_final.hostname or orig_domain).lower()
            is_redirected = bool(resp.history) or (final_url.rstrip("/") != url.rstrip("/"))
            resp.close()

            return {
                "original_url": url,
                "final_url": final_url,
                "status_code": status_code,
                "is_redirected": is_redirected,
                "redirect_history": history_urls,
                "final_domain": final_domain,
                "error": None,
            }
        except Exception as e:
            logger.debug(f"Could not resolve redirects for {url}: {e}")
            return {
                "original_url": url,
                "final_url": url,
                "status_code": None,
                "is_redirected": False,
                "redirect_history": [],
                "final_domain": orig_domain,
                "error": str(e),
            }

    @classmethod
    def is_tracker_or_shortener(cls, domain_or_url: str) -> Tuple[bool, str, str]:
        """
        Checks if a domain or URL matches known telemetry trackers or URL shorteners.
        Returns (is_match, category, matched_domain).
        """
        if "://" in domain_or_url:
            domain = (urlparse(domain_or_url).hostname or "").lower()
        else:
            domain = domain_or_url.lower().split(":")[0].strip("/")

        for logger_dom in cls.IP_LOGGER_DOMAINS:
            if domain == logger_dom or domain.endswith("." + logger_dom):
                return True, "IP_LOGGER", logger_dom

        for short_dom in cls.URL_SHORTENERS:
            if domain == short_dom or domain.endswith("." + short_dom):
                return True, "URL_SHORTENER", short_dom

        return False, "CLEAN", ""

    @classmethod
    def analyze_eml_bytes(cls, raw_bytes: bytes, file_name: str = "email.eml") -> Dict[str, Any]:
        """
        Full end-to-end analysis of an uploaded .eml file.
        Extracts headers, body, URLs, attachments, evaluates ML + SHAP,
        runs heuristic security rules, and produces structured Red Flags.
        """
        cls.load_artifacts()

        # 1. Parse Email using our EmailParser service
        parsed = EmailParser.parse_bytes(raw_bytes)

        headers = parsed.get("headers", {})
        body_data = parsed.get("body", {})
        urls = parsed.get("urls", [])
        attachments = parsed.get("attachments", [])

        subject = headers.get("subject", "") or ""
        plain_text = body_data.get("plain_text", "") or ""
        html_text = body_data.get("html", "") or ""

        # Construct full text for vectorization
        combined_text = f"Subject: {subject}\n\n{plain_text or html_text}".strip()

        # Supplement URLs from text and resolve redirect hops
        existing_urls = {u.get("url") for u in urls if u.get("url")}
        for ext_url in cls.extract_urls(combined_text):
            if ext_url not in existing_urls:
                p_dom = (urlparse(ext_url).hostname or "").lower()
                is_ip = False
                try:
                    ipaddress.ip_address(p_dom)
                    is_ip = True
                except ValueError:
                    pass
                urls.append({
                    "url": ext_url,
                    "domain": p_dom,
                    "anchor_text": "",
                    "source": "plain_text",
                    "is_ip_address": is_ip,
                    "is_deceptive_anchor": False,
                })
                existing_urls.add(ext_url)

        # Resolve redirects and enrich URLs
        for u in urls:
            u_link = u.get("url", "")
            if u_link.startswith(("http://", "https://")):
                res_info = cls.resolve_url_redirect(u_link)
                u["final_url"] = res_info["final_url"]
                u["is_redirected"] = res_info["is_redirected"]
                u["redirect_history"] = res_info["redirect_history"]
                u["status_code"] = res_info["status_code"]
                u["final_domain"] = res_info["final_domain"]
                u["resolution_error"] = res_info["error"]
            else:
                u["final_url"] = u_link
                u["is_redirected"] = False
                u["redirect_history"] = []
                u["status_code"] = None
                u["final_domain"] = (u.get("domain") or "").lower()
                u["resolution_error"] = None

            is_flagged, cat, matched = cls.is_tracker_or_shortener(u["final_url"])
            if not is_flagged:
                is_flagged, cat, matched = cls.is_tracker_or_shortener(u_link)
            u["is_tracker"] = (cat == "IP_LOGGER")
            u["is_shortener"] = (cat == "URL_SHORTENER")
            u["telemetry_category"] = cat
            u["matched_telemetry_domain"] = matched

        parsed["urls"] = urls

        # 2. Run Machine Learning & SHAP Attribution
        ml_result = cls._run_ml_inference(combined_text)

        # 3. Generate Heuristic & SHAP Red Flags
        red_flags = cls._generate_red_flags(parsed, ml_result)

        # 4. Synthesize Final Verdict
        is_phishing = ml_result["is_phishing"]
        high_severity_count = sum(1 for rf in red_flags if rf["severity"] == "High")
        if not is_phishing and high_severity_count >= 1:
            critical_triggers = {
                "Telemetry / IP Logger Tracker Link",
                "Obfuscated URL Shortener Service",
                "Dangerous Executable Attachment",
                "Deceptive Double Extension Attachment",
                "Raw IP Address Destination",
                "Redirect Chain Resolves to Raw IP",
            }
            if any(rf.get("flag_name") in critical_triggers or "Impersonation" in rf.get("flag_name", "") for rf in red_flags):
                is_phishing = True
        elif not is_phishing and high_severity_count >= 2:
            is_phishing = True

        verdict = "Phishing/Malicious" if is_phishing else "Safe/Legitimate"
        confidence_score = (
            ml_result["phishing_probability"] if is_phishing else ml_result["safe_probability"]
        )

        metadata = {
            "subject": subject,
            "from": headers.get("from", {}).get("raw", ""),
            "from_address": headers.get("from", {}).get("address", ""),
            "from_name": headers.get("from", {}).get("name", ""),
            "to": headers.get("to", {}).get("addresses", []),
            "return_path": headers.get("return_path", ""),
            "reply_to": headers.get("reply_to", ""),
            "date": headers.get("date", ""),
            "message_id": headers.get("message_id", ""),
            "total_urls": len(urls),
            "total_attachments": len(attachments),
        }

        return {
            "file_name": file_name,
            "verdict": verdict,
            "is_phishing": is_phishing,
            "confidence_score": round(confidence_score * 100, 2),
            "metadata": metadata,
            "ml_details": {
                "phishing_probability": round(ml_result["phishing_probability"], 4),
                "safe_probability": round(ml_result["safe_probability"], 4),
                "top_shap_features": ml_result["top_shap_features"],
            },
            "red_flags": red_flags,
            "total_red_flags": len(red_flags),
            "authentication": headers.get("authentication", {}),
            "urls": urls,
            "attachments": attachments,
        }

    @classmethod
    def analyze_raw_text(cls, raw_text: str, file_name: str = "raw_email.txt") -> Dict[str, Any]:
        """Analyzes raw text or RFC 822 formatted string."""
        return cls.analyze_eml_bytes(raw_text.encode("utf-8", errors="replace"), file_name=file_name)

    @classmethod
    def analyze_custom_email(
        cls,
        body: str,
        sender: str = "",
        subject: str = "",
        reply_to: str = "",
        attachment_names: Optional[List[str]] = None,
        file_name: str = "custom_email.txt",
    ) -> Dict[str, Any]:
        """Constructs and analyzes an email from structured fields."""
        headers = []
        if sender:
            headers.append(f"From: {sender}")
        if subject:
            headers.append(f"Subject: {subject}")
        if reply_to:
            headers.append(f"Reply-To: {reply_to}")
        headers.append('Content-Type: text/plain; charset="utf-8"')

        raw_rfc = "\r\n".join(headers) + "\r\n\r\n" + body
        result = cls.analyze_raw_text(raw_rfc, file_name=file_name)

        # If attachments were provided as names, inject them into result if missing
        if attachment_names:
            existing = [a.get("filename") for a in result.get("attachments", [])]
            for att_name in attachment_names:
                if att_name and att_name not in existing:
                    ext = os.path.splitext(att_name)[1].lower()
                    result["attachments"].append({
                        "filename": att_name,
                        "extension": ext,
                        "content_type": "application/octet-stream",
                        "size_bytes": 0,
                        "is_dangerous_extension": ext in EmailParser.DANGEROUS_EXTS,
                        "content_disposition": "attachment",
                        "raw_bytes": None,
                    })
            parsed_dummy = {
                "headers": {
                    "from": {"address": sender, "raw": sender, "name": sender.split("<")[0].strip()},
                    "reply_to": reply_to,
                    "authentication": result.get("authentication", {}),
                },
                "urls": result.get("urls", []),
                "attachments": result["attachments"],
            }
            ml_dummy = {
                "phishing_probability": result["ml_details"]["phishing_probability"],
                "top_shap_features": result["ml_details"]["top_shap_features"],
            }
            extra_red_flags = cls._generate_red_flags(parsed_dummy, ml_dummy)
            existing_flags = {(rf["flag_name"], rf["description"]) for rf in result["red_flags"]}
            for rf in extra_red_flags:
                if (rf["flag_name"], rf["description"]) not in existing_flags:
                    result["red_flags"].append(rf)

            high_sev = sum(1 for rf in result["red_flags"] if rf.get("severity") == "High")
            if high_sev >= 1 and result.get("ml_details", {}).get("phishing_probability", 0) > 0.30:
                result["is_phishing"] = True
                result["verdict"] = "Phishing/Malicious"

            result["total_red_flags"] = len(result["red_flags"])
            result["metadata"]["total_attachments"] = len(result["attachments"])

        return result

    @classmethod
    def _run_ml_inference(cls, text: str) -> Dict[str, Any]:
        """Vectorizes text, computes predictions, and calculates SHAP values."""
        if not cls._loaded or cls._model is None or cls._vectorizer is None:
            return {
                "is_phishing": False,
                "phishing_probability": 0.0,
                "safe_probability": 1.0,
                "top_shap_features": [],
            }

        try:
            X = cls._vectorizer.transform([text])
            pred = int(cls._model.predict(X)[0])
            probs = cls._model.predict_proba(X)[0]
            safe_prob = float(probs[0])
            phish_prob = float(probs[1])

            top_features: List[Dict[str, Any]] = []

            # Compute SHAP feature contributions
            if cls._explainer is not None and X.nnz > 0:
                shap_result = cls._explainer(X)
                feature_names = cls._vectorizer.get_feature_names_out()
                contributions = shap_result.values[0]

                # Identify positive contributions toward phishing
                pos_indices = np.where(contributions > 0)[0]
                if len(pos_indices) > 0:
                    sorted_pos = sorted(
                        pos_indices, key=lambda idx: contributions[idx], reverse=True
                    )
                    for idx in sorted_pos[:10]:
                        top_features.append({
                            "feature": feature_names[idx],
                            "contribution": round(float(contributions[idx]), 4),
                        })

            return {
                "is_phishing": bool(pred == 1),
                "phishing_probability": phish_prob,
                "safe_probability": safe_prob,
                "top_shap_features": top_features,
            }

        except Exception as e:
            logger.error(f"Error during ML inference/SHAP calculation: {e}")
            return {
                "is_phishing": False,
                "phishing_probability": 0.0,
                "safe_probability": 1.0,
                "top_shap_features": [],
            }

    @classmethod
    def _generate_red_flags(
        cls, parsed_email: Dict[str, Any], ml_result: Dict[str, Any]
    ) -> List[Dict[str, str]]:
        """
        Translates SHAP feature drivers and heuristic checks into human-readable Red Flags.
        """
        red_flags: List[Dict[str, str]] = []

        headers = parsed_email.get("headers", {})
        from_data = headers.get("from", {})
        from_address = from_data.get("address", "")
        from_name = from_data.get("name", "")
        from_domain = from_address.split("@")[-1].lower() if "@" in from_address else ""

        reply_to = headers.get("reply_to", "")
        reply_domain = ""
        if reply_to and "@" in reply_to:
            reply_domain = reply_to.split("@")[-1].strip("<> ").lower()

        auth = headers.get("authentication", {})
        urls = parsed_email.get("urls", [])
        attachments = parsed_email.get("attachments", [])

        # ----------------------------------------------------
        # 1. SHAP Machine Learning Feature Red Flags
        # ----------------------------------------------------
        top_shap = ml_result.get("top_shap_features", [])
        if top_shap and ml_result.get("phishing_probability", 0) >= 0.40:
            strong_tokens = [f["feature"] for f in top_shap[:5] if f["contribution"] > 0.05]
            if strong_tokens:
                red_flags.append({
                    "flag_name": "ML Phishing Token Driver",
                    "severity": "High" if ml_result.get("phishing_probability", 0) >= 0.70 else "Medium",
                    "description": (
                        f"Machine learning model identified highly suspicious keywords strongly associated "
                        f"with phishing campaigns: {', '.join([repr(t) for t in strong_tokens])} "
                        f"(Top SHAP attribution impact: +{top_shap[0]['contribution']:.2f})."
                    ),
                })

        # ----------------------------------------------------
        # 2. Authentication Indicators (SPF / DKIM / DMARC)
        # ----------------------------------------------------
        spf = auth.get("spf", {})
        spf_status = spf.get("status", "none").lower()
        if spf_status in ["fail", "softfail"]:
            red_flags.append({
                "flag_name": "SPF Authentication Failure",
                "severity": "High" if spf_status == "fail" else "Medium",
                "description": (
                    f"Sender Policy Framework (SPF) check resulted in '{spf_status}'. "
                    f"The sending server is not authorized to deliver mail on behalf of '{from_domain}'."
                ),
            })
        elif spf_status == "none":
            red_flags.append({
                "flag_name": "Missing SPF Verification",
                "severity": "Medium",
                "description": f"Domain '{from_domain}' lacks an authorized SPF policy record.",
            })

        dkim = auth.get("dkim", {})
        dkim_status = dkim.get("status", "none").lower()
        if dkim_status == "fail":
            red_flags.append({
                "flag_name": "DKIM Cryptographic Signature Invalid",
                "severity": "High",
                "description": "DKIM signature failed verification. The message content or headers may have been altered in transit.",
            })
        elif dkim_status == "none" and not auth.get("has_dkim_signature", False):
            red_flags.append({
                "flag_name": "Missing DKIM Signature",
                "severity": "Low",
                "description": "Email lacks DKIM cryptographic signing headers.",
            })

        dmarc = auth.get("dmarc", {})
        dmarc_status = dmarc.get("status", "none").lower()
        if dmarc_status in ["fail", "reject"]:
            red_flags.append({
                "flag_name": "DMARC Alignment Policy Failure",
                "severity": "High",
                "description": f"DMARC policy evaluation failed for domain '{from_domain}' (Policy: {dmarc.get('policy', 'none')}).",
            })

        # ----------------------------------------------------
        # 3. Sender & Header Legitimacy Checks
        # ----------------------------------------------------
        if reply_domain and from_domain:
            is_sub = (reply_domain == from_domain) or reply_domain.endswith("." + from_domain) or from_domain.endswith("." + reply_domain)
            if not is_sub:
                red_flags.append({
                    "flag_name": "Mismatched Reply-To Domain",
                    "severity": "High",
                    "description": (
                        f"Reply-To domain '{reply_domain}' does not match the sender's domain '{from_domain}'. "
                        f"Responses will be diverted to an external destination."
                    ),
                })

        # Brand name impersonation
        if from_name:
            name_lower = from_name.lower()
            for brand in cls.TARGETED_BRANDS:
                if brand in name_lower and brand not in from_domain:
                    red_flags.append({
                        "flag_name": f"Brand Impersonation ({brand.title()})",
                        "severity": "High",
                        "description": (
                            f"Display name claims to represent '{from_name}', but the sending domain "
                            f"is '{from_domain}', which does not belong to {brand.title()}."
                        ),
                    })
                    break

        # Free webmail used for corporate/support alerts
        free_webmail = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com"}
        if from_domain in free_webmail and from_name:
            if any(term in from_name.lower() for term in ["security", "support", "billing", "service", "admin"]):
                red_flags.append({
                    "flag_name": "Free Webmail Service For Administrative Alert",
                    "severity": "Medium",
                    "description": (
                        f"Sender display name implies official administrative authority ('{from_name}'), "
                        f"but uses a public free webmail provider ({from_domain})."
                    ),
                })

        # ----------------------------------------------------
        # 4. Hyperlinks, Trackers, Shorteners & URL Red Flags
        # ----------------------------------------------------
        for u in urls:
            url_str = u.get("url", "")
            domain = (u.get("domain") or "").lower()
            final_url = u.get("final_url") or url_str
            final_domain = (u.get("final_domain") or domain).lower()
            is_redirected = u.get("is_redirected", False)
            hops = u.get("redirect_history", [])

            # Check Telemetry / IP Logger Domains (Grabify, IPLogger, etc.)
            is_ip_logger = False
            matched_logger = None
            for logger_dom in cls.IP_LOGGER_DOMAINS:
                if (
                    domain == logger_dom
                    or domain.endswith("." + logger_dom)
                    or final_domain == logger_dom
                    or final_domain.endswith("." + logger_dom)
                ):
                    is_ip_logger = True
                    matched_logger = logger_dom
                    break

            if is_ip_logger:
                red_flags.append({
                    "flag_name": "Telemetry / IP Logger Tracker Link",
                    "severity": "High",
                    "description": (
                        f"Detected known stealth IP logger / telemetry service '{matched_logger}' in URL '{url_str}'. "
                        f"These services covertly capture victim IP addresses, geographic location, device fingerprints, "
                        f"and network headers upon link access without user consent."
                    ),
                })

            # Check URL Shortener Services (bit.ly, tinyurl.com, etc.)
            is_shortener = False
            matched_shortener = None
            for short_dom in cls.URL_SHORTENERS:
                if domain == short_dom or domain.endswith("." + short_dom):
                    is_shortener = True
                    matched_shortener = short_dom
                    break

            if is_shortener:
                redirect_detail = f" Traced redirect destination: '{final_url}'." if is_redirected and final_url != url_str else ""
                red_flags.append({
                    "flag_name": "Obfuscated URL Shortener Service",
                    "severity": "High",
                    "description": (
                        f"Email employs URL shortener service '{matched_shortener}' ({url_str}) to mask destination.{redirect_detail} "
                        f"Attackers use shorteners to bypass reputation filters and conceal malicious redirect chains."
                    ),
                })

            # Check if resolved destination is a raw IP address
            dest_is_ip = False
            if final_domain:
                try:
                    ipaddress.ip_address(final_domain)
                    dest_is_ip = True
                except ValueError:
                    pass

            if dest_is_ip and is_redirected:
                red_flags.append({
                    "flag_name": "Redirect Chain Resolves to Raw IP",
                    "severity": "High",
                    "description": (
                        f"Short link '{url_str}' redirected across {len(hops)} hop(s) to a raw numeric IP address "
                        f"destination '{final_domain}' ({final_url})."
                    ),
                })
            elif u.get("is_ip_address", False):
                red_flags.append({
                    "flag_name": "Raw IP Address Destination",
                    "severity": "High",
                    "description": (
                        f"Email links directly to numeric IP address '{domain}' ({url_str}) "
                        f"bypassing standard DNS reputation filtering."
                    ),
                })

            # Deceptive anchor text mismatch
            if u.get("is_deceptive_anchor", False):
                red_flags.append({
                    "flag_name": "Deceptive Anchor Text Mismatch",
                    "severity": "High",
                    "description": (
                        f"Link anchor text '{u.get('anchor_text')}' misleads the user to expect one destination, "
                        f"while the actual href directs to '{domain}'."
                    ),
                })

            # Suspicious / high-abuse TLD
            for check_dom in {domain, final_domain}:
                if check_dom:
                    for tld in cls.SUSPICIOUS_TLDS:
                        if check_dom.endswith(tld):
                            red_flags.append({
                                "flag_name": "High-Risk Top-Level Domain (TLD)",
                                "severity": "Medium",
                                "description": f"URL points to high-abuse TLD '{tld}' ({check_dom}).",
                            })
                            break

        # ----------------------------------------------------
        # 5. Attachment Threats
        # ----------------------------------------------------
        for att in attachments:
            fname = att.get("filename", "")
            ext = att.get("extension", "").lower()
            is_danger = att.get("is_dangerous_extension", False)

            # Check double extensions (e.g. invoice.pdf.exe)
            parts = fname.split(".")
            if len(parts) > 2:
                sec_ext = "." + parts[-2].lower()
                final_ext = "." + parts[-1].lower()
                if final_ext in [".exe", ".scr", ".bat", ".vbs", ".js", ".iso", ".ps1"]:
                    red_flags.append({
                        "flag_name": "Deceptive Double Extension Attachment",
                        "severity": "High",
                        "description": (
                            f"Attachment '{fname}' conceals an executable file behind a masqueraded document extension ('{sec_ext}')."
                        ),
                    })

            if is_danger:
                red_flags.append({
                    "flag_name": "Dangerous Executable Attachment",
                    "severity": "High",
                    "description": f"Attachment '{fname}' has an executable or macro extension ('{ext}').",
                })

        # Sort red flags by severity (High -> Medium -> Low)
        order = {"High": 0, "Medium": 1, "Low": 2}
        red_flags.sort(key=lambda rf: order.get(rf.get("severity", "Low"), 3))

        return red_flags


def analyze_email(raw_bytes: bytes, file_name: str = "email.eml") -> Dict[str, Any]:
    """Helper function to analyze raw .eml bytes."""
    return EmailAnalysisService.analyze_eml_bytes(raw_bytes, file_name)


def extract_urls(text: str) -> List[str]:
    """Helper functional interface to extract HTTP/HTTPS URLs from text."""
    return EmailAnalysisService.extract_urls(text)


def resolve_url_redirect(url: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Helper functional interface to safely resolve HTTP redirects."""
    return EmailAnalysisService.resolve_url_redirect(url, timeout)


def is_tracker_or_shortener(domain_or_url: str) -> Tuple[bool, str, str]:
    """Helper functional interface to check for IP loggers and URL shorteners."""
    return EmailAnalysisService.is_tracker_or_shortener(domain_or_url)

