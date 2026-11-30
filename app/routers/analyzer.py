from fastapi import APIRouter, UploadFile, File, Form, HTTPException, status
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

from ..models.email_models import (
    EmailAnalysisRequest,
    EmailAnalysisResponse,
    RawEmailRequest,
)
from ..services.analyzer_service import EmailAnalyzerService
from ..services.parser_service import EmailParserService
from ..services.analyzer import EmailAnalysisService

router = APIRouter(prefix="/api", tags=["Phishing Analysis API"])

analyzer_service = EmailAnalyzerService()
parser_service = EmailParserService()


# Pre-packaged sample emails for demonstration and educational testing
SAMPLES = [
    {
        "id": "bank_phish",
        "name": "🚨 Bank Account Suspension (Urgent Phish)",
        "type": "Phishing",
        "sender": "Chase Security Alert <security-alerts@chase-secure-account.xyz>",
        "subject": "URGENT: Your Chase Online Access Has Been Temporarily Suspended!",
        "reply_to": "verification@chase-support-desk.top",
        "body": """Dear Valued Customer,

We detected unauthorized login attempts from an unknown IP address on your Chase Online Banking account. For your immediate protection, your access has been temporarily suspended.

You must verify your identity within 24 hours to prevent permanent account termination:
👉 Confirm your credentials now: http://194.26.29.112/chase/login.php

Please have your password, card number, and social security number ready to confirm your profile.

Thank you,
Chase Fraud Prevention & Security Department
""",
        "attachments": ["account_verification_form.pdf.exe"],
    },
    {
        "id": "ceo_bec",
        "name": "💼 Executive Wire Transfer (Business Email Compromise)",
        "type": "Phishing",
        "sender": "John Doe - Chief Executive Officer <john.ceo@exec-mail-office.click>",
        "subject": "Confidential: Immediate Wire Transfer Required for Acquisition",
        "reply_to": "confidential-acquisitions@mail-direct.icu",
        "body": """Hi,

Are you at your desk right now?

We are finalizing a time-sensitive confidential asset acquisition today. I need you to initiate an urgent wire transfer of $48,500 immediately to our outside escrow partner.

Due to strict NDAs, do NOT discuss this with anyone in the office or call me on the phone as I am locked in confidential meetings all day. Reply directly to this email for the bank account details.

Regards,
John Doe
CEO
""",
        "attachments": ["acquisition_invoice.xlsm"],
    },
    {
        "id": "safe_github",
        "name": "✅ Legitimate GitHub Pull Request Notification",
        "type": "Safe",
        "sender": "GitHub Notifications <notifications@github.com>",
        "subject": "[GitHub] Pull Request #42 opened: Security patches for Linux kernel modules",
        "reply_to": "reply+AB12CD34@reply.github.com",
        "body": """Hi developer,

A new pull request has been opened by contributor 'dev-linux' in the repository torvalds/linux:

#42: Update network driver buffer handling routines to prevent memory leakage.

You can review the changes, leave comments, and view build test results here:
https://github.com/torvalds/linux/pull/42

---
To change your notification settings, visit your GitHub account settings.
""",
        "attachments": [],
    },
    {
        "id": "package_delivery",
        "name": "📦 DHL / FedEx Fake Delivery Notice",
        "type": "Phishing",
        "sender": "DHL Express Tracking <express-service@gmail.com>",
        "subject": "ACTION REQUIRED: Delivery Exception for Parcel #DHL-984210",
        "reply_to": "dhl-delivery@express-post.club",
        "body": """Dear Customer,

Your parcel #DHL-984210 could not be delivered on October 15 due to an incorrect shipping address and unpaid customs duty fee of $2.99.

Your shipment is currently held at our regional distribution hub and will be returned to sender within 12 hours if unverified.

Track and update your shipping address here:
https://bit.ly/dhl-express-reschedule-delivery

Download your shipping label and customs invoice attached.

DHL Logistics International
""",
        "attachments": ["shipping_label_984210.pdf.scr"],
    },
]


@router.get("/health", summary="Health check")
async def health_check():
    """Verify backend API health status."""
    return {"status": "ok", "service": "PhishGuard Analyzer API", "version": "1.0.0"}


@router.get("/samples", summary="Get sample emails for testing")
async def get_sample_emails():
    """Returns realistic sample emails (phishing, BEC, and legitimate)."""
    return SAMPLES


@router.post(
    "/analyze",
    response_model=EmailAnalysisResponse,
    summary="Analyze structured email content",
)
async def analyze_email(payload: EmailAnalysisRequest):
    """
    Analyzes an email given structured fields: sender, subject, body, reply-to, and attachments.
    """
    try:
        response = analyzer_service.analyze(
            sender=payload.sender or "",
            subject=payload.subject or "",
            body=payload.body,
            reply_to=payload.reply_to or "",
            attachments=payload.attachments or [],
        )
        return response
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}",
        )


@router.post(
    "/analyze-raw",
    response_model=EmailAnalysisResponse,
    summary="Analyze raw email text / RFC 822 format",
)
async def analyze_raw_email(payload: RawEmailRequest):
    """
    Parses and analyzes raw RFC 822 email format (headers + body).
    """
    parsed = parser_service.parse_raw_email(payload.raw_content)
    response = analyzer_service.analyze(
        sender=parsed.get("sender", ""),
        subject=parsed.get("subject", ""),
        body=parsed.get("body", ""),
        reply_to=parsed.get("reply_to", ""),
        attachments=parsed.get("attachments", []),
    )
    return response


@router.post(
    "/analyze-file",
    response_model=EmailAnalysisResponse,
    summary="Analyze uploaded .eml or .txt file",
)
async def analyze_uploaded_file(
    file: UploadFile = File(..., description="Email file (.eml, .txt, .msg)")
):
    """
    Accepts an uploaded email file (.eml or .txt) via multipart form data and evaluates phishing indicators.
    """
    content = await file.read()
    parsed = parser_service.parse_bytes_email(content)
    response = analyzer_service.analyze(
        sender=parsed.get("sender", ""),
        subject=parsed.get("subject", ""),
        body=parsed.get("body", ""),
        reply_to=parsed.get("reply_to", ""),
        attachments=parsed.get("attachments", []),
    )
    return response
