"""
Automated Unit and Integration Tests for PhishGuard Analyzer
"""

import sys
from pathlib import Path

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.services.analyzer_service import EmailAnalyzerService
from app.services.parser_service import EmailParserService
from app.main import app

def test_heuristic_service_phishing():
    service = EmailAnalyzerService()
    result = service.analyze(
        sender="Chase Bank <alert@chase-secure-account.xyz>",
        subject="URGENT: Your Account Has Been Locked!",
        body="Dear customer, your account has been suspended. Confirm credentials at http://194.26.29.112/login immediately within 24 hours.",
        reply_to="support@fraudulent-domain.top",
        attachments=["account_update.pdf.exe"],
    )

    assert result.risk_score >= 60, f"Expected high risk score, got {result.risk_score}"
    assert result.risk_category == "High Phishing Risk"
    assert len(result.indicators) >= 3
    print("[PASS] test_heuristic_service_phishing passed (Score:", result.risk_score, ")")

def test_heuristic_service_safe():
    service = EmailAnalyzerService()
    result = service.analyze(
        sender="GitHub <notifications@github.com>",
        subject="[GitHub] Pull request merged",
        body="Your pull request #10 was successfully merged into main branch. Thank you for your contribution.",
        reply_to="reply@reply.github.com",
        attachments=[],
    )

    assert result.risk_score < 25, f"Expected safe score, got {result.risk_score}"
    assert result.risk_category == "Safe"
    print("[PASS] test_heuristic_service_safe passed (Score:", result.risk_score, ")")

def test_parser_service():
    raw_email = """From: support@example.com
To: user@example.com
Subject: Test Notification
Date: Thu, 15 Oct 2026 12:00:00 +0000
Content-Type: text/plain

Hello world, this is a test email message body.
"""
    parsed = EmailParserService.parse_raw_email(raw_email)
    assert parsed["subject"] == "Test Notification"
    assert "support@example.com" in parsed["sender"]
    assert "Hello world" in parsed["body"]
    print("[PASS] test_parser_service passed")

def test_fastapi_endpoints():
    from fastapi.testclient import TestClient
    client = TestClient(app)

    # 1. Test Landing Page
    res_home = client.get("/")
    assert res_home.status_code == 200
    assert "PhishGuard" in res_home.text
    print("[PASS] test_landing_page (GET /) passed")

    # 2. Test Health API
    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.json()["status"] == "ok"
    print("[PASS] test_api_health (GET /api/health) passed")

    # 3. Test Samples API
    res_samples = client.get("/api/samples")
    assert res_samples.status_code == 200
    assert len(res_samples.json()) >= 3
    print("[PASS] test_api_samples (GET /api/samples) passed")

    # 4. Test Analyze API
    res_analyze = client.post(
        "/api/analyze",
        json={
            "sender": "Security <alert@chase-support.xyz>",
            "subject": "Action Required: Suspended",
            "body": "Immediate action required: click http://194.26.29.112 to verify.",
            "reply_to": "",
            "attachments": ["update.exe"],
        },
    )
    assert res_analyze.status_code == 200
    data = res_analyze.json()
    assert data["risk_score"] >= 60
    print("[PASS] test_api_analyze (POST /api/analyze) passed")

def test_email_parser_full():
    from services.email_parser import EmailParser

    sample_eml = b"""From: "Bank Security" <security@secure-bank.com>
To: Victim User <user@target-org.com>
Subject: Urgent: Verify Security Settings
Return-Path: <bounce@secure-bank.com>
Date: Wed, 15 Oct 2026 14:30:00 +0000
Authentication-Results: mx.example.com;
    spf=pass (example.com: domain of security@secure-bank.com designates 192.0.2.1);
    dkim=pass (test key) header.i=@secure-bank.com;
    dmarc=pass (p=REJECT) header.from=secure-bank.com
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY1"

--BOUNDARY1
Content-Type: multipart/alternative; boundary="BOUNDARY2"

--BOUNDARY2
Content-Type: text/plain; charset="utf-8"

Please review our policy at https://secure-bank.com/policy and update your account.

--BOUNDARY2
Content-Type: text/html; charset="utf-8"

<html>
  <body>
    <p>Dear customer, please visit <a href="http://194.26.29.112/login.php">https://secure-bank.com/login</a> to verify.</p>
  </body>
</html>

--BOUNDARY2--
--BOUNDARY1
Content-Type: application/pdf
Content-Disposition: attachment; filename="statement_october.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJcTl8uXr...
--BOUNDARY1--
"""

    parsed = EmailParser.parse_bytes(sample_eml)

    # 1. Check Key Headers
    assert parsed["headers"]["from"]["address"] == "security@secure-bank.com"
    assert parsed["headers"]["from"]["name"] == "Bank Security"
    assert "user@target-org.com" in parsed["headers"]["to"]["addresses"]
    assert parsed["headers"]["subject"] == "Urgent: Verify Security Settings"
    assert parsed["headers"]["return_path"] == "bounce@secure-bank.com"

    # 2. Check SPF/DKIM/DMARC Authentication
    auth = parsed["headers"]["authentication"]
    assert auth["spf"]["status"] == "pass"
    assert auth["spf"]["is_pass"] is True
    assert auth["dkim"]["status"] == "pass"
    assert auth["dkim"]["domain"] == "@secure-bank.com"
    assert auth["dmarc"]["status"] == "pass"
    assert auth["dmarc"]["policy"] == "reject"

    # 3. Check Plain-text and HTML body contents
    assert "Please review our policy" in parsed["body"]["plain_text"]
    assert "Dear customer, please visit" in parsed["body"]["html"]
    assert parsed["body"]["has_plain_text"] is True
    assert parsed["body"]["has_html"] is True

    # 4. Check Extracted URLs
    urls = parsed["urls"]
    assert len(urls) >= 2
    # Verify deceptive anchor text detection
    ip_url = next((u for u in urls if u["url"] == "http://194.26.29.112/login.php"), None)
    assert ip_url is not None
    assert ip_url["is_ip_address"] is True
    assert ip_url["is_deceptive_anchor"] is True

    # 5. Check Attachments
    atts = parsed["attachments"]
    assert len(atts) == 1
    assert atts[0]["filename"] == "statement_october.pdf"
    assert atts[0]["extension"] == ".pdf"
    assert "pdf" in atts[0]["content_type"]

    print("[PASS] test_email_parser_full passed")


def test_parse_email_api_endpoint():
    from fastapi.testclient import TestClient
    client = TestClient(app)

    eml_content = b"""From: alerts@paypal-notice.xyz
To: customer@victim.com
Subject: Notice: Account Action Required
Return-Path: <bounce@paypal-notice.xyz>
Authentication-Results: mx.target.com; spf=fail; dkim=none; dmarc=fail
Content-Type: text/plain; charset="utf-8"

Please visit http://45.33.32.156/verify to restore access.
"""

    response = client.post(
        "/api/parse-email",
        files={"file": ("sample_phish.eml", eml_content, "message/rfc822")},
    )

    assert response.status_code == 200, f"Expected 200, got {response.status_code}: {response.text}"
    data = response.json()
    assert data["status"] == "success"
    assert data["file_name"] == "sample_phish.eml"
    assert data["headers"]["subject"] == "Notice: Account Action Required"
    assert data["headers"]["authentication"]["spf"]["status"] == "fail"
    assert data["headers"]["authentication"]["dmarc"]["status"] == "fail"
    assert "http://45.33.32.156/verify" in [u["url"] for u in data["urls"]]
    print("[PASS] test_parse_email_api_endpoint passed")


def test_sandbox_runner():
    from services.sandbox import run_sandbox_analysis
    res = run_sandbox_analysis("invoice.pdf.exe")
    assert res["verdict"] in ["Malicious", "Suspicious"]
    assert len(res["sha256"]) == 64
    assert len(res["logs"]) > 5
    print("[PASS] test_sandbox_runner passed (SHA-256:", res["sha256"][:12] + "..., Verdict:", res["verdict"], ")")


def test_url_extraction_and_trackers():
    from services.analyzer import EmailAnalysisService, extract_urls, is_tracker_or_shortener

    # 1. Test extraction
    text = "Review these links: https://grabify.link/EXP77491 and https://bit.ly/test-delivery."
    extracted = extract_urls(text)
    assert len(extracted) == 2
    assert "https://grabify.link/EXP77491" in extracted
    assert "https://bit.ly/test-delivery" in extracted

    # 2. Test tracker/shortener categorization
    is_t, cat_t, dom_t = is_tracker_or_shortener("https://grabify.link/EXP77491")
    assert is_t is True
    assert cat_t == "IP_LOGGER"
    assert dom_t == "grabify.link"

    is_s, cat_s, dom_s = is_tracker_or_shortener("https://bit.ly/test-delivery")
    assert is_s is True
    assert cat_s == "URL_SHORTENER"
    assert dom_s == "bit.ly"

    # 3. Test Email Analysis with Grabify link produces high severity red flag
    analysis = EmailAnalysisService.analyze_custom_email(
        sender="Alerts <delivery@carrier-notice.xyz>",
        subject="Action Required: Package Track",
        body="Track your courier at https://grabify.link/EXP77491 now.",
    )
    assert analysis["is_phishing"] is True
    flag_names = [rf["flag_name"] for rf in analysis["red_flags"]]
    assert "Telemetry / IP Logger Tracker Link" in flag_names
    print("[PASS] test_url_extraction_and_trackers passed")


def test_url_sandbox_detonation():
    from services.sandbox import run_url_sandbox

    # Test Grabify URL in sandbox
    res_grab = run_url_sandbox("https://grabify.link/TRACK982")
    assert res_grab["verdict"] == "Malicious"
    assert res_grab["threat_level"] == "Critical"
    assert res_grab["risk_score"] >= 90
    assert res_grab["is_tracker"] is True
    assert any("grabify.link" in ind for ind in res_grab["matched_indicators"])
    assert len(res_grab["logs"]) > 5

    # Test Bitly shortener URL in sandbox
    res_bit = run_url_sandbox("https://bit.ly/dhl-reschedule-delivery")
    assert res_bit["is_shortener"] is True
    assert res_bit["verdict"] in ["Suspicious", "Malicious"]
    assert any("bit.ly" in ind for ind in res_bit["matched_indicators"])

    print("[PASS] test_url_sandbox_detonation passed")


if __name__ == "__main__":
    print("Running PhishGuard automated test suite...")
    test_heuristic_service_phishing()
    test_heuristic_service_safe()
    test_parser_service()
    test_fastapi_endpoints()
    test_email_parser_full()
    test_parse_email_api_endpoint()
    test_sandbox_runner()
    test_url_extraction_and_trackers()
    test_url_sandbox_detonation()
    print("\n[SUCCESS] ALL TESTS PASSED SUCCESSFULLY!")



